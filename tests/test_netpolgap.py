"""Unit tests for netpolgap."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from netpolgap.analyzer import analyze_cluster, check_reachability
from netpolgap.cli import main
from netpolgap.model import load_manifests
from netpolgap.yaml_lite import YamlParseError, parse_yaml_documents


def _load_inline(yaml_text: str):
    return load_manifests(["-"], stdin_text=yaml_text)


class TestYamlLite(unittest.TestCase):
    def test_multi_doc_and_flow_syntax(self) -> None:
        text = """
# comment
apiVersion: v1
kind: Namespace
metadata: {name: prod, labels: {env: prod}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all
  namespace: prod
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress: []
"""
        docs = parse_yaml_documents(text)
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0].data["metadata"]["name"], "prod")
        self.assertEqual(docs[0].data["metadata"]["labels"], {"env": "prod"})
        self.assertEqual(docs[1].data["spec"]["podSelector"], {})
        self.assertEqual(docs[1].data["spec"]["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(docs[1].data["spec"]["ingress"], [])

    def test_json_input(self) -> None:
        payload = json.dumps(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": "p1", "namespace": "app"},
                "spec": {"podSelector": {}, "ingress": [{}]},
            }
        )
        docs = parse_yaml_documents(payload)
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0].data["metadata"]["name"], "p1")

    def test_tab_indentation_raises(self) -> None:
        with self.assertRaises(YamlParseError):
            parse_yaml_documents("a:\n\tb: 1\n")

    def test_quoted_strings_and_comments(self) -> None:
        text = """
a: "hello # not comment"
b: 'it''s fine'
c: 5432 # inline comment
d: true
e: null
"""
        docs = parse_yaml_documents(text)
        d = docs[0].data
        self.assertEqual(d["a"], "hello # not comment")
        self.assertEqual(d["b"], "it's fine")
        self.assertEqual(d["c"], 5432)
        self.assertIs(d["d"], True)
        self.assertIsNone(d["e"])


class TestAnalyzerRules(unittest.TestCase):
    def test_and_or_split_peer_detected(self) -> None:
        cluster = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: split-bug
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: db
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              env: prod
        - podSelector:
            matchLabels:
              app: api
"""
        )
        findings = analyze_cluster(cluster)
        ids = [f.rule_id for f in findings]
        self.assertIn("AND_OR_SPLIT_PEER", ids)

    def test_and_combined_peer_not_flagged(self) -> None:
        cluster = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: combined-ok
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: db
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              env: prod
          podSelector:
            matchLabels:
              app: api
"""
        )
        findings = analyze_cluster(cluster)
        ids = [f.rule_id for f in findings]
        self.assertNotIn("AND_OR_SPLIT_PEER", ids)

    def test_open_rule_allow_all(self) -> None:
        cluster = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: wide-open
spec:
  podSelector: {}
  ingress:
    - {}
"""
        )
        findings = analyze_cluster(cluster)
        self.assertTrue(any(f.rule_id == "OPEN_RULE_ALLOW_ALL" and f.severity == "error" for f in findings))

    def test_ipblock_with_selector_error(self) -> None:
        cluster = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: bad-peer
spec:
  podSelector: {}
  ingress:
    - from:
        - ipBlock:
            cidr: 10.0.0.0/8
          podSelector:
            matchLabels:
              app: web
"""
        )
        findings = analyze_cluster(cluster)
        self.assertIn("IPBLOCK_WITH_SELECTOR", [f.rule_id for f in findings])

    def test_ipblock_except_invalid(self) -> None:
        cluster = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: bad-except
spec:
  podSelector: {}
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
            except:
              - 192.168.1.0/24
"""
        )
        findings = analyze_cluster(cluster)
        self.assertIn("IPBLOCK_EXCEPT_INVALID", [f.rule_id for f in findings])

    def test_egress_metadata_exposed_and_fixed(self) -> None:
        exposed = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: egress-all
spec:
  podSelector: {}
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
"""
        )
        self.assertIn("EGRESS_METADATA_EXPOSED", [f.rule_id for f in analyze_cluster(exposed)])

        safe = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: egress-safe
spec:
  podSelector: {}
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
"""
        )
        self.assertNotIn("EGRESS_METADATA_EXPOSED", [f.rule_id for f in analyze_cluster(safe)])

    def test_egress_dns_lockout_and_allow(self) -> None:
        locked = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: no-dns
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
      ports:
        - protocol: TCP
          port: 443
"""
        )
        self.assertIn("EGRESS_DNS_LOCKOUT", [f.rule_id for f in analyze_cluster(locked)])

        with_dns = _load_inline(
            """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: has-dns
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
      ports:
        - protocol: TCP
          port: 443
        - protocol: UDP
          port: 53
"""
        )
        self.assertNotIn("EGRESS_DNS_LOCKOUT", [f.rule_id for f in analyze_cluster(with_dns)])

    def test_orphan_unprotected_dead_peer_and_port_mismatch(self) -> None:
        cluster = _load_inline(
            """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          ports:
            - name: http
              containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: worker
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-netpol
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: nonexistent
      ports:
        - protocol: TCP
          port: 80
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ghost-policy
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: ghost
  ingress: []
"""
        )
        ids = {f.rule_id for f in analyze_cluster(cluster)}
        self.assertIn("ORPHAN_POLICY", ids)
        self.assertIn("UNPROTECTED_WORKLOAD", ids)
        self.assertIn("DEAD_PEER_SELECTOR", ids)
        self.assertIn("PORT_MISMATCH", ids)
        self.assertIn("POLICY_TYPES_GAP", ids)

    def test_additive_policy_bypass(self) -> None:
        cluster = _load_inline(
            """
apiVersion: v1
kind: Pod
metadata:
  name: db
  namespace: prod
  labels:
    app: db
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-db
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: db
  policyTypes: [Ingress]
  ingress: []
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-ns
  namespace: prod
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector: {}
"""
        )
        ids = [f.rule_id for f in analyze_cluster(cluster)]
        self.assertIn("ADDITIVE_POLICY_BYPASS", ids)

    def test_match_expressions_operators(self) -> None:
        cluster = _load_inline(
            """
apiVersion: v1
kind: Pod
metadata:
  name: svc-a
  namespace: prod
  labels:
    tier: backend
    env: prod
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: expr-pol
  namespace: prod
spec:
  podSelector:
    matchExpressions:
      - key: tier
        operator: In
        values: [backend, data]
      - key: env
        operator: Exists
      - key: deprecated
        operator: DoesNotExist
      - key: env
        operator: NotIn
        values: [dev]
  policyTypes: [Ingress, Egress]
  ingress: []
  egress: []
"""
        )
        ids = [f.rule_id for f in analyze_cluster(cluster)]
        self.assertNotIn("ORPHAN_POLICY", ids)
        self.assertNotIn("UNPROTECTED_WORKLOAD", ids)


class TestReachability(unittest.TestCase):
    BASE_MANIFEST = """
apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    env: prod
---
apiVersion: v1
kind: Namespace
metadata:
  name: staging
  labels:
    env: staging
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          ports:
            - name: http
              containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: db
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: db
    spec:
      containers:
        - name: db
          ports:
            - name: pg
              containerPort: 5432
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: rogue
  namespace: staging
spec:
  template:
    metadata:
      labels:
        app: api
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db-ingress
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: db
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              env: prod
          podSelector:
            matchLabels:
              app: api
      ports:
        - protocol: TCP
          port: pg
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-egress
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Egress]
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: db
      ports:
        - protocol: TCP
          port: 5400
          endPort: 5500
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
      ports:
        - protocol: TCP
          port: 443
"""

    def test_pod_to_pod_allowed_via_named_port_and_endport(self) -> None:
        cluster = _load_inline(self.BASE_MANIFEST)
        res = check_reachability(cluster, "prod/api", "prod/db", port=5432, proto="TCP")
        self.assertTrue(res.allowed)
        self.assertEqual(res.egress.mode, "policy-allow")
        self.assertEqual(res.ingress.mode, "policy-allow")

    def test_pod_to_pod_denied_cross_namespace(self) -> None:
        cluster = _load_inline(self.BASE_MANIFEST)
        res = check_reachability(cluster, "staging/rogue", "prod/db", port=5432, proto="TCP")
        self.assertFalse(res.allowed)
        self.assertEqual(res.egress.mode, "default-allow")
        self.assertEqual(res.ingress.mode, "policy-deny")

    def test_pod_to_pod_denied_wrong_port(self) -> None:
        cluster = _load_inline(self.BASE_MANIFEST)
        res = check_reachability(cluster, "prod/api", "prod/db", port=3306, proto="TCP")
        self.assertFalse(res.allowed)

    def test_pod_to_external_ip_and_except(self) -> None:
        cluster = _load_inline(self.BASE_MANIFEST)
        ok = check_reachability(cluster, "prod/api", "1.1.1.1", port=443, proto="TCP")
        self.assertTrue(ok.allowed)
        blocked_imds = check_reachability(cluster, "prod/api", "169.254.169.254", port=443, proto="TCP")
        self.assertFalse(blocked_imds.allowed)
        self.assertEqual(blocked_imds.egress.mode, "policy-deny")


class TestCli(unittest.TestCase):
    def test_cli_formats_and_fail_on(self) -> None:
        example_path = str(Path(__file__).resolve().parent.parent / "examples" / "shop.yaml")

        out = io.StringIO()
        with redirect_stdout(out):
            rc = main([example_path, "--format", "json", "--fail-on", "error"])
        self.assertEqual(rc, 2)
        payload = json.loads(out.getvalue())
        self.assertGreater(payload["summary"]["errors"], 0)
        rule_ids = {f["rule_id"] for f in payload["findings"]}
        self.assertIn("AND_OR_SPLIT_PEER", rule_ids)
        self.assertIn("EGRESS_DNS_LOCKOUT", rule_ids)
        self.assertIn("EGRESS_METADATA_EXPOSED", rule_ids)
        self.assertIn("ADDITIVE_POLICY_BYPASS", rule_ids)
        self.assertIn("PORT_MISMATCH", rule_ids)

        md_out = io.StringIO()
        with redirect_stdout(md_out):
            rc_md = main([example_path, "--format", "md"])
        self.assertEqual(rc_md, 0)
        self.assertIn("## netpolgap report", md_out.getvalue())

    def test_cli_reachability_exit_codes(self) -> None:
        example_path = str(Path(__file__).resolve().parent.parent / "examples" / "shop.yaml")
        out = io.StringIO()
        with redirect_stdout(out):
            # Because of the AND_OR_SPLIT_PEER bug, web in prod can reach db:5432!
            rc = main([example_path, "--from", "prod/web", "--to", "prod/db", "--port", "5432"])
        self.assertEqual(rc, 0)
        self.assertIn("ALLOWED", out.getvalue())

        out2 = io.StringIO()
        with redirect_stdout(out2):
            # db egress only allows TCP 443 to 0.0.0.0/0 except 10.0.0.0/8, so 10.0.0.5:443 is DENIED
            rc2 = main([example_path, "--from", "prod/db", "--to", "10.0.0.5", "--port", "443"])
        self.assertEqual(rc2, 1)
        self.assertIn("DENIED", out2.getvalue())

    def test_cli_directory_scan_and_clean_exit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.yaml"
            p.write_text(
                """
apiVersion: v1
kind: Pod
metadata:
  name: solo
  namespace: prod
  labels:
    app: solo
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: solo-deny
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: solo
  policyTypes: [Ingress, Egress]
  ingress: []
  egress: []
""",
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main([td, "--fail-on", "info"])
            self.assertEqual(rc, 0)
            self.assertIn("No NetworkPolicy gaps found.", out.getvalue())

    def test_cli_invalid_endpoint_returns_2(self) -> None:
        example_path = str(Path(__file__).resolve().parent.parent / "examples" / "shop.yaml")
        err = io.StringIO()
        with redirect_stderr(err):
            rc = main([example_path, "--from", "prod/missing", "--to", "prod/db"])
        self.assertEqual(rc, 2)
        self.assertIn("not found", err.getvalue())



    def test_policy_types_defaulting_and_cronjob_and_list(self) -> None:
        cluster = _load_inline(
            """
apiVersion: v1
kind: List
items:
  - apiVersion: batch/v1
    kind: CronJob
    metadata:
      name: nightly
      namespace: ops
    spec:
      jobTemplate:
        spec:
          template:
            metadata:
              labels:
                app: nightly
            spec:
              containers:
                - name: job
                  ports:
                    - containerPort: 8080
  - apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: ops-egress-implicit
      namespace: ops
    spec:
      podSelector:
        matchLabels:
          app: nightly
      egress: []
"""
        )
        self.assertEqual(len(cluster.workloads), 1)
        self.assertEqual(len(cluster.policies), 1)
        # Per K8s API spec: omitting policyTypes when egress is present sets [Ingress, Egress]
        self.assertEqual(cluster.policies[0].policy_types, ["Ingress", "Egress"])
        self.assertEqual(analyze_cluster(cluster), [])

    def test_no_workload_checks_mode(self) -> None:
        cluster = _load_inline(
            """
apiVersion: v1
kind: Pod
metadata:
  name: lonely
  namespace: prod
  labels:
    app: lonely
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ghost
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: ghost
  ingress: []
"""
        )
        findings = analyze_cluster(cluster, check_workloads=False)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
