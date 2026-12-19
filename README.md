# netpolgap

**Offline Kubernetes `NetworkPolicy` semantic analyzer and pod-to-pod reachability replayer.**

Pure Python standard library (zero third-party dependencies, no cluster or `kubectl` required).

## Why this exists

Kubernetes `NetworkPolicy` manifests pass YAML/schema validation even when their runtime semantics do the opposite of what the author intended:

- **The AND-vs-OR YAML dash trap**: Putting `namespaceSelector` and `podSelector` in two separate `-` list items turns `namespace AND pod` into `(all pods in namespace) OR (matching pods in the local namespace)`.
- **Default-allow until selected**: Any workload with zero selecting policies for `Ingress` or `Egress` stays completely open in that direction.
- **Additive union across policies**: Multiple policies selecting the same pod are OR-ed, never intersected—so a broad monitoring or namespace policy silently punches a hole through a strict deny policy.
- **Egress DNS lockout**: Restricting egress without allowing UDP/TCP port 53 silently breaks all in-cluster DNS resolution.
- **Cloud metadata (IMDS) exposure**: Allowing `0.0.0.0/0` egress without excluding `169.254.169.254/32` leaves cloud instance credentials reachable from compromised pods.
- **Service port vs containerPort confusion**: `NetworkPolicy` matches pod `containerPort`, not Kubernetes `Service` port.

`netpolgap` parses your Kubernetes YAML/JSON manifests offline (including `Namespace`, `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob`, `List`, and `NetworkPolicy`), replays Kubernetes selector and `policyTypes` semantics, flags isolation gaps with `file:line` provenance, and answers concrete pod-to-pod or pod-to-IP reachability queries.

## Install

Requires Python 3.10+. No external packages needed.

```bash
git clone https://github.com/rashedhasan090/netpolgap.git
cd netpolgap
pip install -e .
```

Or run directly without installing:

```bash
python3 -m netpolgap path/to/manifests/
```

## Usage

### 1. Audit manifests for NetworkPolicy gaps

```bash
# Scan a file or directory recursively
netpolgap examples/shop.yaml

# JSON or Markdown output for CI
netpolgap k8s/ --format json --fail-on error
netpolgap k8s/ --format md

# Lint standalone NetworkPolicy files without workload manifests
netpolgap policies/ --no-workload-checks --fail-on warn

# Read from stdin
kubectl get netpol,deploy,ns -A -o yaml | netpolgap -
```

### 2. Replay pod-to-pod or pod-to-IP reachability

Evaluates both the source workload's **Egress** policies and the destination workload's **Ingress** policies (with named ports, `endPort` ranges, `matchExpressions`, and `ipBlock.except` CIDR math):

```bash
netpolgap examples/shop.yaml --from prod/web --to prod/db --port 5432 --proto TCP
netpolgap examples/shop.yaml --from prod/db --to 10.0.0.5 --port 443
```

Exit codes in reachability mode: `0` = `ALLOWED`, `1` = `DENIED`, `2` = invalid endpoint or error.

## Demo

Running `netpolgap examples/shop.yaml`:

```text
netpolgap 0.1.0: scanned 3 NetworkPolicy(s), 4 workload(s), 2 namespace(s)
Found 10 issue(s): 1 error, 7 warn, 2 info

[ERROR] AND_OR_SPLIT_PEER  examples/shop.yaml:110  (prod/db-allow-api)
  Ingress rule #1 splits namespaceSelector (env=prod) and podSelector (app=api) into separate list items (OR instead of AND): allows ALL pods in matching namespaces OR matching pods in 'prod'.
  hint: Remove the leading '-' on the second selector so both keys sit in one peer item (AND).
[WARN] EGRESS_DNS_LOCKOUT  examples/shop.yaml:58  (Deployment prod/db)
  Egress is restricted by [db-allow-api] with 1 rule(s), but NO rule permits UDP/TCP port 53 (DNS resolution will fail).
  hint: Allow UDP/TCP port 53 egress to kube-system/kube-dns.
[WARN] UNPROTECTED_WORKLOAD  examples/shop.yaml:78  (Deployment monitoring/scraper)
  Workload is selected by 0 NetworkPolicies; both Ingress and Egress are default-allow (wide open).
  hint: Add a default-deny or workload-scoped NetworkPolicy in this namespace.
[WARN] EGRESS_METADATA_EXPOSED  examples/shop.yaml:118  (prod/db-allow-api)
  Egress ipBlock '0.0.0.0/0' permits cloud metadata endpoint 169.254.169.254/32 (IMDS).
  hint: Add '169.254.169.254/32' (or '169.254.0.0/16') to ipBlock.except.
[WARN] ADDITIVE_POLICY_BYPASS  examples/shop.yaml:130  (Deployment prod/db)
  Kubernetes unions NetworkPolicies additively: 'allow-all-ns-metrics' (namespaceSelector: {} (allows all namespaces)) opens Ingress on this workload despite stricter policy [db-allow-api].
  hint: Narrow the broader policy's podSelector or peer rules so it does not undermine strict isolation.
[WARN] PORT_MISMATCH  examples/shop.yaml:158  (prod/web-ingress)
  Ingress allows port 80/TCP, but selected workload(s) only declare containerPorts: 8080/TCP(http).
  hint: Align NetworkPolicy port/protocol with containerPort (not Service port).
```

Checking whether `prod/web` can unexpectedly reach `prod/db:5432` because of the `AND_OR_SPLIT_PEER` bug:

```text
$ netpolgap examples/shop.yaml --from prod/web --to prod/db --port 5432
ALLOWED  prod/web -> prod/db:5432/TCP
  Egress  (prod/web): ALLOW [default-allow] - No Egress NetworkPolicy selects this workload (default-allow).
  Ingress (prod/db): ALLOW [policy-allow] - Allowed by 1 matching ingress rule(s).
    matched: prod/db-allow-api ingress#1 (examples/shop.yaml:106)
```

## Checks

| Rule ID | Severity | What it catches |
| --- | --- | --- |
| `AND_OR_SPLIT_PEER` | `error` | Adjacent `namespaceSelector`-only and `podSelector`-only peers in `from:`/`to:` (OR instead of AND) |
| `OPEN_RULE_ALLOW_ALL` | `error` | Empty rule `{}` or omitted `from:`/`to:` allowing all traffic from/to everywhere |
| `IPBLOCK_WITH_SELECTOR` | `error` | `ipBlock` combined with `podSelector`/`namespaceSelector` in the same peer (forbidden by K8s) |
| `IPBLOCK_EXCEPT_INVALID` | `error` | Invalid CIDR or `ipBlock.except` entry that is not a strict subnet of `ipBlock.cidr` |
| `EGRESS_METADATA_EXPOSED` | `warn` | Egress `ipBlock` covers `169.254.169.254/32` (cloud IMDS) without excluding it in `except:` |
| `EGRESS_DNS_LOCKOUT` | `warn` | Workload has restrictive Egress rules but no rule permits port 53 (DNS) |
| `ADDITIVE_POLICY_BYPASS` | `warn` | A broad policy selects the same workload as a strict/deny policy, unioning them open |
| `UNPROTECTED_WORKLOAD` | `warn` | Workload has no `NetworkPolicy` covering Ingress (or neither direction) |
| `ORPHAN_POLICY` | `warn` | `NetworkPolicy` `podSelector` matches 0 workloads in its namespace |
| `DEAD_PEER_SELECTOR` | `warn` | Peer `podSelector`/`namespaceSelector` matches 0 workloads in loaded manifests |
| `PORT_MISMATCH` | `warn` | Ingress policy port/protocol does not match any declared `containerPort` on selected workloads |
| `POLICY_TYPES_GAP` | `info` | Workload has Ingress policy coverage only, leaving Egress default-allow |

## Running tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT
