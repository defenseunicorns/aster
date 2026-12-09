#!/usr/bin/env python3
# Copyright 2026 Defense Unicorns, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Clean Room — Privileged: asterctl smoke against the real test-only agent.

Build first with:
  cargo build --locked -p asterctl -p aster-agent \
    --bin asterctl --bin aster-agent-acceptance-fixture \
    --features aster-agent/client,aster-agent/acceptance-test-provider

This uses only ephemeral, unprotected test provisioning, never a deployed node.
"""

import base64
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
if not TARGET.is_absolute():
    TARGET = ROOT / TARGET
CLI = TARGET / "debug/asterctl"
FIXTURE = TARGET / "debug/aster-agent-acceptance-fixture"


class RealAgentTest(unittest.TestCase):
    def test_status_publish_query_and_subscribe(self):
        self.assertTrue(CLI.is_file(), "build asterctl first")
        self.assertTrue(FIXTURE.is_file(), "build the test-only agent fixture first")
        with tempfile.TemporaryDirectory(prefix="asterctl-real-") as directory:
            root = Path(directory).resolve(strict=True)
            subprocess.run(
                [str(FIXTURE), "prepare", "--root", str(root)],
                check=True, capture_output=True, timeout=30,
            )
            config_path = root / "agent.json"
            config = json.loads(config_path.read_text())
            host, port = config["application"]["listen"].rsplit(":", 1)
            common = [str(CLI), "--host", host, "--port", port, "--timeout", "2",
                      "--token-file", config["credentials"]["client_token_file"]]

            def cli(*arguments, success=True):
                result = subprocess.run(common + list(arguments), capture_output=True, timeout=10)
                if success:
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                return result

            with (root / "agent.log").open("wb") as log:
                agent = subprocess.Popen([str(FIXTURE), "--config", str(config_path)],
                                         stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 30
                    while True:
                        status = cli("--json", "status", success=False)
                        if status.returncode == 0:
                            break
                        self.assertIsNone(agent.poll(), "test agent exited during startup")
                        self.assertLess(time.monotonic(), deadline, "test agent did not become ready")
                    self.assertEqual(len(base64.b64decode(json.loads(status.stdout)["identity"])), 32)
                    self.assertTrue(cli("status").stdout)
                    self.assertEqual(cli("subscriptions").stdout, b"")
                    self.assertEqual(json.loads(cli("subscriptions", "--json").stdout), [])
                    publication = ["--journal", str(root / "publication.redb"), "--client-id", "cli-smoke-source"]
                    cli("publication-init", *publication)
                    publish = ["--json", "publish", *publication, "--topic", "chat.events",
                               "--scope", "mission/team/alpha"]
                    finite = sys.platform == "linux"
                    if finite:
                        publish += ["--ttl-ms", "60000"]
                    publish += ["asterctl upstream smoke"]
                    first = json.loads(cli(*publish).stdout)
                    replay = json.loads(cli("--json", "publication-retry", *publication, "--sequence", "1").stdout)
                    self.assertTrue(first["inserted"])
                    self.assertEqual(first["result"], replay)
                    self.assertEqual(first["result"]["operationSequence"], "1")
                    if sys.platform == "linux":
                        blob_payload = bytes(range(256)) * 257 + b"multi-page-tail"
                        blob_source = root / "durable-blob.bin"
                        blob_source.write_bytes(blob_payload)
                        durable_blob = ["--json", "blob", "publish", "--file", str(blob_source),
                                        "--topic", "chat.events", "--scope", "mission/team/alpha",
                                        "--operation-key", "cli-smoke-blob-durable"]
                        durable_first = json.loads(cli(*durable_blob).stdout)
                        durable_retry = json.loads(cli(*durable_blob).stdout)
                        self.assertTrue(durable_first["inserted"])
                        self.assertFalse(durable_retry["inserted"])
                        self.assertEqual(durable_first["id"], durable_retry["id"])
                        self.assertNotIn("ttlMs", durable_first)
                        durable_status = json.loads(cli(
                            "--json", "blob", "status",
                            "--publication-id", durable_first["publicationId"],
                            "--topic", "chat.events", "--scope", "mission/team/alpha").stdout)
                        self.assertEqual(
                            durable_status["publicationId"],
                            durable_first["publicationId"],
                        )
                        self.assertEqual(
                            durable_status["phase"],
                            "BLOB_PUBLICATION_PHASE_AVAILABLE",
                        )
                        self.assertEqual(durable_status["blobId"], durable_first["id"])
                        self.assertEqual(
                            durable_status["durablePlaintextBytes"],
                            str(len(blob_payload)),
                        )
                        durable_output = root / "durable-output.bin"
                        durable_read = json.loads(cli(
                            "--json", "blob", "read", "--id", durable_first["id"],
                            "--topic", "chat.events", "--scope", "mission/team/alpha",
                            "--output", str(durable_output)).stdout)
                        self.assertEqual(durable_output.read_bytes(), blob_payload)
                        self.assertEqual(durable_read["id"], durable_first["id"])
                        self.assertNotIn("ttlMs", durable_read)

                        interrupted_output = root / "interrupted-output.bin"
                        agent.send_signal(signal.SIGSTOP)
                        try:
                            interrupted = cli(
                                "blob", "read", "--id", durable_first["id"],
                                "--topic", "chat.events", "--scope", "mission/team/alpha",
                                "--output", str(interrupted_output), success=False)
                        finally:
                            agent.send_signal(signal.SIGCONT)
                        self.assertNotEqual(interrupted.returncode, 0)
                        self.assertIn(b"discarded 0 authenticated bytes", interrupted.stderr)
                        self.assertFalse(interrupted_output.exists())
                        self.assertEqual(
                            list(root.glob(".asterctl-blob-*.partial")),
                            [],
                        )
                        resumed_read = json.loads(cli(
                            "--json", "blob", "read", "--id", durable_first["id"],
                            "--topic", "chat.events", "--scope", "mission/team/alpha",
                            "--output", str(interrupted_output)).stdout)
                        self.assertEqual(interrupted_output.read_bytes(), blob_payload)
                        self.assertEqual(resumed_read["id"], durable_first["id"])

                        finite_source = root / "finite-blob.bin"
                        finite_source.write_bytes(blob_payload + b"finite")
                        finite_blob = json.loads(cli(
                            "--json", "blob", "publish", "--file", str(finite_source),
                            "--topic", "chat.events", "--scope", "mission/team/alpha",
                            "--operation-key", "cli-smoke-blob-finite", "--ttl-ms", "60000").stdout)
                        self.assertEqual(finite_blob["ttlMs"], "60000")
                        finite_output = root / "finite-output.bin"
                        finite_read = json.loads(cli(
                            "--json", "blob", "read", "--id", finite_blob["id"],
                            "--topic", "chat.events", "--scope", "mission/team/alpha",
                            "--output", str(finite_output)).stdout)
                        self.assertEqual(finite_output.read_bytes(), blob_payload + b"finite")
                        self.assertEqual(finite_read["ttlMs"], "60000")

                        no_clobber = root / "existing-output.bin"
                        no_clobber.write_bytes(b"sentinel")
                        refused = cli("blob", "read", "--id", durable_first["id"],
                                      "--topic", "chat.events", "--scope", "mission/team/alpha",
                                      "--output", str(no_clobber), success=False)
                        self.assertNotEqual(refused.returncode, 0)
                        self.assertEqual(no_clobber.read_bytes(), b"sentinel")
                        zero_ttl = cli("blob", "publish", "--file", str(blob_source),
                                       "--topic", "chat.events", "--scope", "mission/team/alpha",
                                       "--operation-key", "cli-smoke-blob-zero", "--ttl-ms", "0",
                                       success=False)
                        self.assertNotEqual(zero_ttl.returncode, 0)
                        self.assertIn(b"TTL must be an integer from 1", zero_ttl.stderr)
                    events = json.loads(cli("--json", "query", "--topic", "chat.events",
                                            "--scope", "mission/team/*", "--limit", "1").stdout)
                    self.assertEqual(len(events), 1)
                    self.assertEqual(first["result"]["receipt"]["eventId"], events[0]["id"])
                    if finite:
                        self.assertEqual(events[0]["ttlMs"], "60000")
                    else:
                        self.assertNotIn("ttlMs", events[0])
                    self.assertEqual(base64.b64decode(events[0]["payload"]), b"asterctl upstream smoke")
                    cli("publication-ack", *publication, "--sequence", "1")
                    subscription = ["--json", "subscribe", *publication, "--scope", "mission/team/alpha",
                                    "--operation-key", "cli-smoke-subscribe", "chat.events"]
                    created = json.loads(cli(*subscription).stdout)
                    repeated = json.loads(cli(*subscription).stdout)
                    self.assertTrue(created["inserted"])
                    self.assertFalse(repeated["inserted"])
                    self.assertEqual(created["subscriptionId"], repeated["subscriptionId"])
                    self.assertEqual(len(base64.b64decode(created["subscriptionId"])), 32)
                    self.assertEqual(created["operation_key"], "cli-smoke-subscribe")
                    descendant = json.loads(cli(
                        "subscribe", *publication, "chat.events", "--scope=mission/team/alpha/*",
                        "--operation-key=cli-smoke-descendant", "--json").stdout)
                    listed = json.loads(cli("subscriptions", "--json").stdout)
                    expected = [
                        {"subscriptionId": created["subscriptionId"], "topic": "chat.events",
                         "scope": "mission/team/alpha", "includeDescendantScopes": False,
                         "operationKey": base64.b64encode(b"cli-smoke-subscribe").decode()},
                        {"subscriptionId": descendant["subscriptionId"], "topic": "chat.events",
                         "scope": "mission/team/alpha", "includeDescendantScopes": True,
                         "operationKey": base64.b64encode(b"cli-smoke-descendant").decode()},
                    ]
                    expected.sort(key=lambda row: base64.b64decode(row["subscriptionId"]))
                    self.assertEqual(listed, expected)
                    text = cli("subscriptions").stdout.decode()
                    self.assertEqual(text.count("SUBSCRIPTION:\n"), 2)
                    self.assertIn('"mission/team/alpha"', text)
                    self.assertIn('"mission/team/alpha/*"', text)
                    self.assertIn('"cli-smoke-subscribe"', text)
                    self.assertIn('"cli-smoke-descendant"', text)
                    for row in expected:
                        self.assertIn(row["subscriptionId"], text)
                    removed = cli("unsubscribe", *publication, created["subscriptionId"])
                    self.assertEqual(removed.stdout, b"Subscription removed\n")
                    remaining = json.loads(cli("subscriptions", "--json").stdout)
                    self.assertEqual(remaining, [row for row in expected
                                                if row["subscriptionId"] != created["subscriptionId"]])
                    self.assertEqual(json.loads(cli("unsubscribe", *publication, created["subscriptionId"],
                                                    "--json").stdout), {"alreadyAbsent": True})
                    self.assertEqual(json.loads(cli("unsubscribe", *publication, descendant["subscriptionId"],
                                                    "--json").stdout), {"alreadyAbsent": False})
                    self.assertEqual(cli("unsubscribe", *publication, descendant["subscriptionId"]).stdout,
                                     b"Subscription already absent\n")
                    self.assertEqual(json.loads(cli("subscriptions", "--json").stdout), [])
                    # Replace only the temporary fixture token file, not the agent's in-memory token.
                    Path(config["credentials"]["client_token_file"]).write_text("incorrect-test-token-" * 3)
                    for arguments in (("status",), ("subscriptions",),
                                      ("unsubscribe", *publication, created["subscriptionId"])):
                        denied = cli(*arguments, success=False)
                        self.assertEqual(denied.returncode, 1)
                        self.assertEqual(denied.stdout, b"")
                        self.assertIn(b"unauthenticated", denied.stderr)
                        self.assertNotIn(b"incorrect-test-token-", denied.stderr)
                finally:
                    agent.terminate()
                    try:
                        agent.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        agent.kill()
                        agent.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
