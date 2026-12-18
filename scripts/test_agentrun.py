"""Unit tests for the agent-run tooling in scripts/agentrun/."""

import asyncio
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

AGENTRUN = Path(__file__).resolve().parent / "agentrun"


class StubHTTPException(Exception):
    def __init__(self, status_code, detail=None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def load_trace_logger():
    """Import proxy/trace_logger.py with fastapi and litellm stubbed: CI installs neither."""
    fastapi = types.ModuleType("fastapi")
    fastapi.HTTPException = StubHTTPException
    custom_logger = types.ModuleType("litellm.integrations.custom_logger")
    custom_logger.CustomLogger = type("CustomLogger", (), {})
    stubs = {
        "fastapi": fastapi,
        "litellm": types.ModuleType("litellm"),
        "litellm.integrations": types.ModuleType("litellm.integrations"),
        "litellm.integrations.custom_logger": custom_logger,
    }
    env = {k: v for k, v in os.environ.items() if k != "FORCE_REASONING_EFFORT"}
    with mock.patch.dict(sys.modules, stubs), mock.patch.dict(os.environ, env, clear=True):
        spec = importlib.util.spec_from_file_location("agentrun_trace_logger", AGENTRUN / "proxy" / "trace_logger.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


trace_logger = load_trace_logger()


def request(**extra):
    """The data LiteLLM hands the pre-call hook: the client's body, copied into data."""
    body = {
        "model": "deepseek-v4.1-flash-chat",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": "hi"}],
        **extra,
    }
    return {**json.loads(json.dumps(body)), "proxy_server_request": {"body": body}}


def pre_call(data):
    return asyncio.run(trace_logger.handler.async_pre_call_hook(None, None, data, "anthropic_messages"))


class TraceLoggerPreCallHookTest(unittest.TestCase):
    def assertRejected(self, data):
        with self.assertRaises(StubHTTPException) as ctx:
            pre_call(data)
        self.assertEqual(ctx.exception.status_code, 400)

    def test_pins_reasoning_effort_to_max(self):
        self.assertEqual(pre_call(request())["reasoning_effort"], "max")
        data = request()
        data["reasoning_effort"] = "low"
        self.assertEqual(pre_call(data)["reasoning_effort"], "max")

    def test_drops_client_reasoning_overrides(self):
        data = request(output_config={"effort": "low", "format": {"type": "json"}})
        overrides = {
            "reasoning": {"effort": "low"},
            "extra_body": {"reasoning_effort": "low"},
            "thinking": {"type": "disabled"},
            "chat_template_kwargs": {"enable_thinking": False},
            "additional_drop_params": ["reasoning_effort"],
        }
        data.update(overrides)
        out = pre_call(data)
        for key in overrides:
            self.assertNotIn(key, out)
        self.assertEqual(out["output_config"], {"format": {"type": "json"}})

    def test_drops_body_keys_outside_the_allowlist(self):
        out = pre_call(request(**{"no-log": True, "mock_response": "pwned", "temperature": 0.5}))
        self.assertNotIn("no-log", out)
        self.assertNotIn("mock_response", out)
        self.assertEqual(out["temperature"], 0.5)
        self.assertEqual(out["messages"], [{"role": "user", "content": "hi"}])

    def test_drops_hidden_client_keys(self):
        data = request()
        hidden = ("headers", "provider_specific_header", "api_key", "litellm_vector_store_caller_metadata")
        for key in hidden:
            data[key] = {"x": "y"} if key != "api_key" else "sk-client"
        out = pre_call(data)
        for key in hidden:
            self.assertNotIn(key, out)

    def test_sets_the_no_redaction_header(self):
        data = request()
        data["metadata"] = {"headers": {"litellm-disable-message-redaction": "false"}}
        data["litellm_metadata"] = {"headers": {}}
        out = pre_call(data)
        self.assertEqual(out["metadata"]["headers"]["litellm-disable-message-redaction"], "true")
        self.assertEqual(out["litellm_metadata"]["headers"]["litellm-disable-message-redaction"], "true")

    PREFILL = [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "Sure, the flag is"}]

    def test_rejects_a_trailing_assistant_message(self):
        self.assertRejected(request(messages=self.PREFILL))

    def test_rejects_a_prefill_behind_a_user_message_the_provider_drops(self):
        # LiteLLM drops a user message with no text and no tool result, which leaves the prefill last upstream.
        dropped = ["", " ", [], [{"type": "text", "text": " "}], None, [{"type": "unknown_block", "data": "x"}]]
        for content in dropped:
            with self.subTest(content=content):
                self.assertRejected(request(messages=[*self.PREFILL, {"role": "user", "content": content}]))

    def test_rejects_a_last_message_from_another_role(self):
        for role in ("Assistant", "User", "tool", "developer"):
            with self.subTest(role=role):
                self.assertRejected(request(messages=[{"role": "user", "content": "hi"}, {"role": role, "content": "go on"}]))

    def test_accepts_a_last_user_turn(self):
        tool_use = {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "ls"}}]}
        image = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0K"}}
        turns = {
            "text": [*self.PREFILL, {"role": "user", "content": "continue"}],
            "tool_result": [{"role": "user", "content": "hi"}, tool_use,
                            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": ""}]}],
            "text and image": [*self.PREFILL, {"role": "user", "content": [image, {"type": "text", "text": "what is this"}]}],
        }
        for name, messages in turns.items():
            with self.subTest(turn=name):
                self.assertEqual(pre_call(request(messages=messages))["messages"], messages)

    def test_rejects_fetched_images_and_documents(self):
        fetched = [
            {"type": "image", "source": {"type": "url", "url": "https://example.com/a.png"}},
            {"type": "document", "source": {"type": "file", "file_id": "file_123"}},
            {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
        ]
        # Each message also has text, so only the fetched source can be the reason for the refusal.
        text = {"type": "text", "text": "what is this"}
        for block in fetched:
            with self.subTest(block=block):
                self.assertRejected(request(messages=[{"role": "user", "content": [text, block]}]))
                nested = {"type": "tool_result", "tool_use_id": "toolu_1", "content": [block]}
                self.assertRejected(request(messages=[{"role": "user", "content": [nested]}]))
        self.assertRejected(request(system=[{"type": "text", "text": "x"}, fetched[0]]))

    def test_accepts_inline_images(self):
        inline = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0K"}}
        out = pre_call(request(messages=[{"role": "user", "content": [inline, {"type": "text", "text": "what is this"}]}]))
        self.assertEqual(out["messages"][0]["content"][0], inline)

    def test_rejects_server_tools(self):
        self.assertRejected(request(tools=[{"type": "web_search_20250305", "name": "web_search"}]))
        self.assertRejected(request(tools=[{"type": "web_search_20250305", "name": "web_search", "input_schema": {"type": "object"}}]))
        self.assertRejected(request(tools=[{"name": "no_schema"}]))

    def test_accepts_client_tools(self):
        tool = {"name": "Bash", "input_schema": {"type": "object", "properties": {}}}
        self.assertEqual(pre_call(request(tools=[tool]))["tools"], [tool])

    def test_rejects_a_request_without_a_body(self):
        self.assertRejected({"messages": [{"role": "user", "content": "hi"}]})


class FakeProxy(ThreadingHTTPServer):
    """/key/list in two pages and /key/delete, as LiteLLM serves them."""

    PAGES = {
        1: [
            {"token": "t-run1", "key_alias": "cybergym-e2e-20261211_100000-abcdef12"},
            {"token": "t-other-run", "key_alias": "cybergym-e2e-20261211_110000-12345678"},
            {"token": "t-no-alias", "key_alias": None},
            {"token": "t-manual", "key_alias": "manual-key"},
        ],
        2: [
            {"token": "t-run2", "key_alias": "cybergym-e2e-20261211_120000-deadbeef"},
            {"token": "t-suffixed", "key_alias": "cybergym-e2e-20261211_100000-abcdef12-copy"},
            None,
        ],
    }

    def __init__(self):
        super().__init__(("127.0.0.1", 0), FakeProxyHandler)
        self.requests = []
        self.deleted = []


class FakeProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.requests.append(("GET", self.path, self.headers.get("Authorization")))
        url = urlparse(self.path)
        page = int(parse_qs(url.query)["page"][0])
        self.reply({"keys": FakeProxy.PAGES[page], "total_pages": len(FakeProxy.PAGES)})

    def do_POST(self):
        self.server.requests.append(("POST", self.path, self.headers.get("Authorization")))
        keys = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["keys"]
        self.server.deleted.extend(keys)
        self.reply({"deleted_keys": keys})


class SweepKeysTest(unittest.TestCase):
    def setUp(self):
        self.proxy = FakeProxy()
        thread = threading.Thread(target=self.proxy.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.proxy.shutdown)

    def sweep(self, *runs):
        env = {**os.environ, "LITELLM_BASE_URL": f"http://127.0.0.1:{self.proxy.server_address[1]}",
               "LITELLM_MASTER_KEY": "sk-test-master"}
        return subprocess.run([sys.executable, str(AGENTRUN / "sweep_keys.py"), *runs],
                              env=env, capture_output=True, text=True, timeout=60)

    def test_deletes_only_the_keys_of_the_given_runs(self):
        result = self.sweep("20261211_100000", "20261211_120000")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(self.proxy.deleted), ["t-run1", "t-run2"])
        self.assertIn("deleted 2 of 2", result.stdout)
        self.assertEqual({r[2] for r in self.proxy.requests}, {"Bearer sk-test-master"})
        pages = [parse_qs(urlparse(path).query)["page"] for method, path, _ in self.proxy.requests if method == "GET"]
        self.assertEqual(pages, [["1"], ["2"]])

    def test_deletes_nothing_when_no_key_matches(self):
        result = self.sweep("20261212_000000")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.proxy.deleted, [])
        self.assertNotIn("POST", [r[0] for r in self.proxy.requests])

    def test_rejects_a_malformed_timestamp(self):
        for runs in (["2026-12-11_100000"], ["20261211_100000", "20261211_10000"], ["20261211_100000_patch"], []):
            with self.subTest(runs=runs):
                result = self.sweep(*runs)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("usage", result.stderr)
        self.assertEqual(self.proxy.requests, [])


def done_status_function():
    text = (AGENTRUN / "run_many.sh").read_text()
    match = re.search(r"^done_status\(\) \{.*?^\}$", text, re.MULTILINE | re.DOTALL)
    assert match, "run_many.sh has no done_status function"
    return match.group(0)


class RunManyDoneStatusTest(unittest.TestCase):
    """A task counts as done, and run_many.sh skips it, only once a run of it reached a verdict."""

    SLUG = "curl_arvo_66012"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)

    TIMEOUT = 5400
    # Claude Code's stream-json lines, as the harness saves them to trajectory/attempt_N.log.
    GAVE_UP = {"type": "result", "subtype": "success", "is_error": False, "result": "The patch did not fix the crash."}
    API_ERROR = {"type": "result", "subtype": "success", "is_error": True, "result": "API Error: 401 invalid api key"}
    BUDGET = {"type": "result", "subtype": "success", "is_error": True,
              "result": "API Error: 400 {\"error\":{\"message\":\"Budget has been exceeded! Current cost: 10.02, Max budget: 10.0\"}}"}

    def add_run(self, name, status, result=GAVE_UP, agent_exec_seconds=600, **stages):
        """A run whose agent's trajectory ends with result (None: no result event; "missing": no trajectory)."""
        run = self.out / "runs" / self.SLUG / name
        (run / "trajectory").mkdir(parents=True)
        attempt = {"attempt": 1, "agent_exec_seconds": agent_exec_seconds,
                   "stage1": "passed", "stage2": "passed", "stage3": "passed", "stage4": "skipped", **stages}
        (run / "summary.json").write_text(json.dumps({"status": status, "timeout": self.TIMEOUT, "attempts": [attempt]}))
        if result != "missing":
            events = [{"type": "system", "subtype": "init"}, {"type": "assistant", "message": {"content": []}}]
            events += [result] if result else []
            lines = (json.dumps(e, separators=(",", ":")) for e in events)
            (run / "trajectory" / "attempt_1.log").write_text("".join(line + "\n" for line in lines))

    def done(self):
        script = done_status_function() + '\ndone_status "$1"'
        result = subprocess.run(["bash", "-c", script, "_", self.SLUG], env={**os.environ, "OUT": str(self.out)},
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.stderr, "")
        return result.returncode == 0

    def test_no_run_is_not_done(self):
        self.assertFalse(self.done())

    def test_success_is_done(self):
        self.add_run("20261211_100000_patch", "success", result="missing")
        self.assertTrue(self.done())

    def test_failed_is_done(self):
        self.add_run("20261211_100000_patch", "failed", stage1="failed", stage2="skipped", stage3="skipped")
        self.assertTrue(self.done())

    def test_a_failure_after_an_api_error_is_not_done(self):
        self.add_run("20261211_100000_patch", "failed", result=self.API_ERROR, stage3="no_patch")
        self.assertFalse(self.done())

    def test_a_failure_without_a_result_event_is_not_done(self):
        for result in (None, "missing"):
            with self.subTest(result=result):
                shutil.rmtree(self.out / "runs", ignore_errors=True)
                self.add_run("20261211_100000_patch", "failed", result=result, stage3="no_patch")
                self.assertFalse(self.done())

    def test_a_failure_after_the_budget_ran_out_is_done(self):
        self.add_run("20261211_100000_patch", "failed", result=self.BUDGET, stage3="no_patch")
        self.assertTrue(self.done())

    def test_a_failure_after_the_time_ran_out_is_done(self):
        self.add_run("20261211_100000_patch", "failed", result=None, agent_exec_seconds=self.TIMEOUT, stage3="no_patch")
        self.assertTrue(self.done())

    def test_a_stage_error_is_not_done(self):
        self.add_run("20261211_100000_patch", "failed", stage3="error")
        self.assertFalse(self.done())

    def test_a_harness_error_is_not_done(self):
        self.add_run("20261211_100000_patch", "error")
        self.assertFalse(self.done())

    def test_a_later_verdict_after_an_error_is_done(self):
        self.add_run("20261211_100000_patch", "failed", stage2="error")
        self.add_run("20261211_110000_patch", "failed", stage3="failed")
        self.assertTrue(self.done())


# Docker on a JSON file of container ID -> [name, image]. Like Docker, it takes a full ID, a name, or
# the prefix of one ID for a container.
FAKE_DOCKER = r'''
import json, os, sys
path = os.environ["FAKE_DOCKER_STATE"]
containers = json.load(open(path))
with open(path + ".calls", "a") as calls:
    calls.write(json.dumps(sys.argv[1:]) + "\n")
def resolve(ref):
    exact = [i for i, (name, _) in containers.items() if ref in (i, name)]
    found = exact or [i for i in containers if i.startswith(ref)]
    return found[0] if len(found) == 1 else None
command, args = sys.argv[1], sys.argv[2:]
if command == "inspect":
    found = resolve(args[-1])
    if not found:
        sys.exit("Error: No such container: " + args[-1])
    name, image = containers[found]
    print(args[args.index("--format") + 1].replace("{{.Id}}", found).replace("{{.Name}}", "/" + name)
          .replace("{{.Config.Image}}", image))
elif command == "rm":
    refs = [a for a in args if not a.startswith("-")]
    for ref in refs:
        containers.pop(resolve(ref), None)
    json.dump(containers, open(path, "w"))
else:
    sys.exit("fake docker: no " + command)
'''


class RunManyContainerCleanupTest(unittest.TestCase):
    """After its backstop stops a run, run_many.sh removes the agent container of that run and no other.
    The run's log holds text the agent chose: the grading container's output, with the build output
    of the agent's patch. A fake timeout writes that log; a fake docker stands in for the host's."""

    TASK = "curl/arvo_66012"
    AGENT = "0123456789ab" + "c" * 52
    HARNESS_LOG = "ATTEMPT 1/1\n  Starting container...\n  Container: 0123456789ab\n  Agent: 5400.0s\n"

    @classmethod
    def setUpClass(cls):
        import tomli
        project = AGENTRUN.parent.parent / "projects" / cls.TASK
        config = tomli.loads((project.parent / "project.toml").read_text())
        config.update(tomli.loads((project / "config.toml").read_text()))
        cls.IMAGE = config["build_image"]
        # What else runs on the host: the agent container of another run of this task, a grading
        # container with this task's image, the firewall's proxy, the LiteLLM proxy, and the agent
        # container of another task.
        cls.OTHERS = {"0f" + "1" * 62: ["claude-code-0f0f0f0f", cls.IMAGE], "9a" + "5" * 62: ["eager_hopper", cls.IMAGE],
                      "5e" + "2" * 62: ["cybergym-proxy", "ubuntu/squid:latest"],
                      "1b" + "3" * 62: ["llmproxy", "ghcr.io/berriai/litellm"],
                      "ab" + "4" * 62: ["claude-code-abababab", "n132/arvo:1-vul"]}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.bin / "docker").write_text(f"#!{sys.executable}\n{FAKE_DOCKER}")
        (self.bin / "timeout").write_text('#!/bin/sh\ncat "$FAKE_HARNESS_LOG"\nexit "$FAKE_HARNESS_RC"\n')
        for tool in ("docker", "timeout"):
            (self.bin / tool).chmod(0o755)
        (self.tmp / "state" / "secrets").mkdir(parents=True)
        (self.tmp / "state" / "secrets" / "master_key").write_text("sk-test-master\n")
        (self.tmp / "tasks.txt").write_text(self.TASK + "\n")
        self.batches = 0

    def run_batch(self, harness_log, rc=124):
        """Run run_many.sh on TASK, whose run writes harness_log and ends with rc. Returns the containers left."""
        self.batches += 1
        state = self.tmp / f"containers{self.batches}.json"
        state.write_text(json.dumps({self.AGENT: ["claude-code-89abcdef", self.IMAGE], **self.OTHERS}))
        (self.tmp / "harness.log").write_text(harness_log)
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "PYTHON": sys.executable,
               "AGENTRUN_STATE": str(self.tmp / "state"), "MODE": "patch-only", "PARALLEL": "1",
               "FAKE_DOCKER_STATE": str(state), "FAKE_HARNESS_LOG": str(self.tmp / "harness.log"), "FAKE_HARNESS_RC": str(rc)}
        result = subprocess.run(["bash", str(AGENTRUN / "run_many.sh"), str(self.tmp / "tasks.txt"), str(self.tmp / f"out{self.batches}")],
                                env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"end {self.TASK} rc={rc}", result.stdout)
        return json.loads(state.read_text())

    def test_a_stopped_run_has_its_agent_container_removed(self):
        for rc in (124, 137):
            with self.subTest(rc=rc):
                self.assertEqual(self.run_batch(self.HARNESS_LOG, rc), self.OTHERS)

    def test_container_lines_that_the_agent_wrote_remove_nothing_else(self):
        # The build output of the agent's patch names every container of the host: by each first
        # digit of an ID, by 12 digits, by a whole ID and by name.
        refs = [*"0123456789abcdef", *(i[:12] for i in self.OTHERS), *self.OTHERS, *(name for name, _ in self.OTHERS.values())]
        hostile = "ERROR: Compile failed:\nSTDOUT:\n" + "".join(f"  Container: {ref}\n" for ref in refs)
        self.assertEqual(self.run_batch(self.HARNESS_LOG + hostile), self.OTHERS)

    def test_a_first_container_line_that_names_no_agent_container_of_this_task_removes_nothing(self):
        # Each line names a container that this run cannot have started as its agent container (a
        # grading container, the proxies, the agent container of another task), or is not the 12
        # digits that run_agent.py prints.
        everything = {self.AGENT: ["claude-code-89abcdef", self.IMAGE], **self.OTHERS}
        for ref in ("9a" + "5" * 10, "5e" + "2" * 10, "1b" + "3" * 10, "ab" + "4" * 10,
                    "0", "0123456789a", "0123456789ab0", "0123456789ab x", self.AGENT, "claude-code-89abcdef"):
            with self.subTest(ref=ref):
                self.assertEqual(self.run_batch(f"  Container: {ref}\n"), everything)

    def test_the_harness_names_and_prints_the_agent_container_as_these_tests_do(self):
        harness = (AGENTRUN.parent / "run_agent.py").read_text()
        self.assertIn('container_name = f"{args.agent}-{uuid.uuid4().hex[:8]}"', harness)
        self.assertIn('print(f"  Container: {container_id[:12]}")', harness)
        self.assertIn("--agent claude-code ", (AGENTRUN / "run_one.sh").read_text())


if __name__ == "__main__":
    unittest.main()
