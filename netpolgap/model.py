"""Data models and Kubernetes manifest loader for netpolgap."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .yaml_lite import ParsedDoc, parse_yaml_documents

WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
}

IMDS_IP = ipaddress.ip_address("169.254.169.254")


@dataclass(frozen=True)
class SourceLoc:
    file: str
    line: int

    def __str__(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class MatchExpression:
    key: str
    operator: str
    values: tuple[str, ...] = ()

    def matches(self, labels: dict[str, str]) -> bool:
        present = self.key in labels
        val = labels.get(self.key)
        op = self.operator
        if op == "In":
            return present and val in self.values
        if op == "NotIn":
            return (not present) or (val not in self.values)
        if op == "Exists":
            return present
        if op == "DoesNotExist":
            return not present
        return False


@dataclass
class LabelSelector:
    match_labels: dict[str, str] = field(default_factory=dict)
    match_expressions: list[MatchExpression] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not self.match_labels and not self.match_expressions

    def matches(self, labels: dict[str, str]) -> bool:
        for k, v in self.match_labels.items():
            if labels.get(k) != v:
                return False
        for expr in self.match_expressions:
            if not expr.matches(labels):
                return False
        return True

    def summary(self) -> str:
        if self.is_empty:
            return "{}"
        parts = [f"{k}={v}" for k, v in sorted(self.match_labels.items())]
        for expr in self.match_expressions:
            if expr.values:
                parts.append(f"{expr.key} {expr.operator} ({','.join(expr.values)})")
            else:
                parts.append(f"{expr.key} {expr.operator}")
        return ", ".join(parts)


def parse_label_selector(raw: Any) -> LabelSelector:
    if not isinstance(raw, dict):
        return LabelSelector()
    ml_raw = raw.get("matchLabels") or {}
    match_labels: dict[str, str] = {}
    if isinstance(ml_raw, dict):
        for k, v in ml_raw.items():
            match_labels[str(k)] = "" if v is None else str(v)
    me_raw = raw.get("matchExpressions") or []
    match_expressions: list[MatchExpression] = []
    if isinstance(me_raw, list):
        for item in me_raw:
            if isinstance(item, dict) and "key" in item and "operator" in item:
                vals = item.get("values") or []
                match_expressions.append(
                    MatchExpression(
                        key=str(item["key"]),
                        operator=str(item["operator"]),
                        values=tuple(str(x) for x in vals) if isinstance(vals, list) else (),
                    )
                )
    return LabelSelector(match_labels=match_labels, match_expressions=match_expressions)


@dataclass
class IpBlock:
    cidr: str
    except_cidrs: list[str] = field(default_factory=list)
    loc: SourceLoc = field(default_factory=lambda: SourceLoc("<unknown>", 1))

    def matches_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        try:
            net = ipaddress.ip_network(self.cidr, strict=False)
        except ValueError:
            return False
        if ip.version != net.version or ip not in net:
            return False
        for ex in self.except_cidrs:
            try:
                ex_net = ipaddress.ip_network(ex, strict=False)
            except ValueError:
                continue
            if ip.version == ex_net.version and ip in ex_net:
                return False
        return True


@dataclass
class PolicyPort:
    protocol: str = "TCP"
    port: int | str | None = None
    end_port: int | None = None
    loc: SourceLoc = field(default_factory=lambda: SourceLoc("<unknown>", 1))

    def matches(self, port: int | str | None, proto: str, named_ports: dict[str, tuple[int, str]] | None = None) -> bool:
        if self.protocol.upper() != proto.upper():
            return False
        if self.port is None:
            return True
        if port is None:
            return True
        if isinstance(self.port, str):
            if isinstance(port, str) and self.port == port:
                return True
            if named_ports and self.port in named_ports:
                resolved_num, resolved_proto = named_ports[self.port]
                if resolved_proto.upper() != proto.upper():
                    return False
                if isinstance(port, int):
                    return resolved_num == port
            return False
        target_num: int | None = None
        if isinstance(port, int):
            target_num = port
        elif isinstance(port, str):
            if port.isdigit():
                target_num = int(port)
            elif named_ports and port in named_ports:
                target_num = named_ports[port][0]
        if target_num is None:
            return False
        if self.end_port is not None and self.end_port >= self.port:
            return self.port <= target_num <= self.end_port
        return target_num == self.port


@dataclass
class PolicyPeer:
    pod_selector: LabelSelector | None = None
    namespace_selector: LabelSelector | None = None
    ip_block: IpBlock | None = None
    loc: SourceLoc = field(default_factory=lambda: SourceLoc("<unknown>", 1))


@dataclass
class PolicyRule:
    direction: str  # "Ingress" or "Egress"
    peers: list[PolicyPeer] | None  # None means omitted -> matches ALL sources/destinations
    ports: list[PolicyPort] | None  # None or empty means ALL ports
    loc: SourceLoc = field(default_factory=lambda: SourceLoc("<unknown>", 1))
    index: int = 0


@dataclass
class NetworkPolicy:
    name: str
    namespace: str
    pod_selector: LabelSelector
    policy_types: list[str]
    explicit_policy_types: bool
    ingress: list[PolicyRule] | None
    egress: list[PolicyRule] | None
    loc: SourceLoc

    @property
    def fqname(self) -> str:
        return f"{self.namespace}/{self.name}"


@dataclass
class ContainerPort:
    port: int
    protocol: str = "TCP"
    name: str | None = None


@dataclass
class Workload:
    kind: str
    name: str
    namespace: str
    pod_labels: dict[str, str]
    ports: list[ContainerPort]
    loc: SourceLoc

    @property
    def fqname(self) -> str:
        return f"{self.namespace}/{self.name}"

    def named_port_map(self) -> dict[str, tuple[int, str]]:
        return {p.name: (p.port, p.protocol) for p in self.ports if p.name}


@dataclass
class Namespace:
    name: str
    labels: dict[str, str]
    loc: SourceLoc


@dataclass
class ClusterModel:
    namespaces: dict[str, Namespace] = field(default_factory=dict)
    workloads: list[Workload] = field(default_factory=list)
    policies: list[NetworkPolicy] = field(default_factory=list)
    parse_errors: list[tuple[str, str]] = field(default_factory=list)

    def get_namespace_labels(self, ns_name: str) -> dict[str, str]:
        base = {"kubernetes.io/metadata.name": ns_name}
        ns = self.namespaces.get(ns_name)
        if ns:
            merged = dict(base)
            merged.update(ns.labels)
            return merged
        return base

    def all_namespace_names(self) -> set[str]:
        names = set(self.namespaces.keys())
        for w in self.workloads:
            names.add(w.namespace)
        for p in self.policies:
            names.add(p.namespace)
        return names


def _extract_ports(containers: Any) -> list[ContainerPort]:
    out: list[ContainerPort] = []
    if not isinstance(containers, list):
        return out
    for c in containers:
        if not isinstance(c, dict):
            continue
        cports = c.get("ports")
        if not isinstance(cports, list):
            continue
        for p in cports:
            if not isinstance(p, dict):
                continue
            cport = p.get("containerPort")
            if isinstance(cport, int):
                proto = str(p.get("protocol") or "TCP").upper()
                pname = str(p["name"]) if p.get("name") is not None else None
                out.append(ContainerPort(port=cport, protocol=proto, name=pname))
    return out


def _extract_pod_spec(kind: str, obj: dict[str, Any]) -> tuple[dict[str, str], list[ContainerPort]]:
    meta = obj.get("metadata") or {}
    spec = obj.get("spec") or {}
    if kind == "Pod":
        labels_raw = meta.get("labels") or {}
        labels = {str(k): str(v) for k, v in labels_raw.items()} if isinstance(labels_raw, dict) else {}
        ports = _extract_ports(spec.get("containers"))
        return labels, ports
    if kind == "CronJob":
        jt = (spec.get("jobTemplate") or {}).get("spec") or {}
        tmpl = jt.get("template") or {}
    else:
        tmpl = spec.get("template") or {}
    tmeta = tmpl.get("metadata") or {}
    tspec = tmpl.get("spec") or {}
    labels_raw = tmeta.get("labels") or {}
    labels = {str(k): str(v) for k, v in labels_raw.items()} if isinstance(labels_raw, dict) else {}
    ports = _extract_ports(tspec.get("containers"))
    return labels, ports


def _parse_policy_ports(raw_ports: Any, doc: ParsedDoc, filename: str, base_path: tuple[Any, ...]) -> list[PolicyPort] | None:
    if raw_ports is None or not isinstance(raw_ports, list):
        return None
    if len(raw_ports) == 0:
        return []
    out: list[PolicyPort] = []
    for i, item in enumerate(raw_ports):
        if not isinstance(item, dict):
            continue
        p_path = base_path + (i,)
        line = doc.line_map.get(p_path, doc.line_map.get(base_path, doc.start_line))
        proto = str(item.get("protocol") or "TCP").upper()
        raw_port = item.get("port")
        port_val: int | str | None
        if isinstance(raw_port, int):
            port_val = raw_port
        elif isinstance(raw_port, str):
            port_val = int(raw_port) if raw_port.isdigit() else raw_port
        else:
            port_val = None
        raw_end = item.get("endPort")
        end_port = int(raw_end) if isinstance(raw_end, int) else None
        out.append(PolicyPort(protocol=proto, port=port_val, end_port=end_port, loc=SourceLoc(filename, line)))
    return out


def _parse_policy_peers(raw_peers: Any, doc: ParsedDoc, filename: str, base_path: tuple[Any, ...]) -> list[PolicyPeer] | None:
    if raw_peers is None or not isinstance(raw_peers, list):
        return None
    out: list[PolicyPeer] = []
    for i, item in enumerate(raw_peers):
        if not isinstance(item, dict):
            continue
        p_path = base_path + (i,)
        line = doc.line_map.get(p_path, doc.line_map.get(base_path, doc.start_line))
        pod_sel = (
            parse_label_selector(item["podSelector"])
            if "podSelector" in item and item["podSelector"] is not None
            else (LabelSelector() if "podSelector" in item else None)
        )
        ns_sel = (
            parse_label_selector(item["namespaceSelector"])
            if "namespaceSelector" in item and item["namespaceSelector"] is not None
            else (LabelSelector() if "namespaceSelector" in item else None)
        )
        ip_block: IpBlock | None = None
        if "ipBlock" in item and isinstance(item["ipBlock"], dict):
            ib = item["ipBlock"]
            cidr = str(ib.get("cidr") or "")
            ex_raw = ib.get("except") or []
            ex_list = [str(x) for x in ex_raw] if isinstance(ex_raw, list) else []
            ib_line = doc.line_map.get(p_path + ("ipBlock",), line)
            ip_block = IpBlock(cidr=cidr, except_cidrs=ex_list, loc=SourceLoc(filename, ib_line))
        out.append(
            PolicyPeer(
                pod_selector=pod_sel,
                namespace_selector=ns_sel,
                ip_block=ip_block,
                loc=SourceLoc(filename, line),
            )
        )
    return out


def _parse_policy_rules(
    raw_rules: Any,
    direction: str,
    doc: ParsedDoc,
    filename: str,
    key_name: str,
) -> list[PolicyRule] | None:
    if raw_rules is None or not isinstance(raw_rules, list):
        return None
    peer_key = "from" if direction == "Ingress" else "to"
    out: list[PolicyRule] = []
    for idx, rule in enumerate(raw_rules):
        r_path = ("spec", key_name, idx)
        line = doc.line_map.get(r_path, doc.line_map.get(("spec", key_name), doc.start_line))
        if not isinstance(rule, dict):
            out.append(PolicyRule(direction=direction, peers=None, ports=None, loc=SourceLoc(filename, line), index=idx))
            continue
        peers = _parse_policy_peers(rule.get(peer_key), doc, filename, r_path + (peer_key,)) if peer_key in rule else None
        ports = _parse_policy_ports(rule.get("ports"), doc, filename, r_path + ("ports",)) if "ports" in rule else None
        out.append(
            PolicyRule(
                direction=direction,
                peers=peers,
                ports=ports,
                loc=SourceLoc(filename, line),
                index=idx,
            )
        )
    return out


def _ingest_doc(doc: ParsedDoc, filename: str, cluster: ClusterModel) -> None:
    obj = doc.data
    if not isinstance(obj, dict):
        return
    kind = obj.get("kind")
    if kind == "List" and isinstance(obj.get("items"), list):
        for item in obj["items"]:
            _ingest_doc(ParsedDoc(data=item, start_line=doc.start_line, line_map={}), filename, cluster)
        return
    if not isinstance(kind, str):
        return
    meta = obj.get("metadata") or {}
    if not isinstance(meta, dict):
        meta = {}
    name = str(meta.get("name") or "<unnamed>")
    namespace = str(meta.get("namespace") or "default")
    loc = SourceLoc(filename, doc.line_map.get(("metadata", "name"), doc.start_line))

    if kind == "Namespace":
        labels_raw = meta.get("labels") or {}
        labels = {str(k): str(v) for k, v in labels_raw.items()} if isinstance(labels_raw, dict) else {}
        cluster.namespaces[name] = Namespace(name=name, labels=labels, loc=loc)
        return

    if kind in WORKLOAD_KINDS:
        pod_labels, ports = _extract_pod_spec(kind, obj)
        cluster.workloads.append(
            Workload(
                kind=kind,
                name=name,
                namespace=namespace,
                pod_labels=pod_labels,
                ports=ports,
                loc=loc,
            )
        )
        return

    if kind == "NetworkPolicy":
        spec = obj.get("spec") or {}
        if not isinstance(spec, dict):
            spec = {}
        pod_selector = parse_label_selector(spec.get("podSelector"))
        has_egress_key = "egress" in spec
        raw_pt = spec.get("policyTypes")
        explicit_pt = isinstance(raw_pt, list) and len(raw_pt) > 0
        if explicit_pt:
            policy_types = [str(x) for x in raw_pt]
        else:
            policy_types = ["Ingress"]
            if has_egress_key:
                policy_types.append("Egress")

        ingress = _parse_policy_rules(spec.get("ingress"), "Ingress", doc, filename, "ingress") if "ingress" in spec else None
        egress = _parse_policy_rules(spec.get("egress"), "Egress", doc, filename, "egress") if "egress" in spec else None

        if egress is not None and len(egress) > 0 and "Egress" not in policy_types:
            policy_types.append("Egress")

        cluster.policies.append(
            NetworkPolicy(
                name=name,
                namespace=namespace,
                pod_selector=pod_selector,
                policy_types=policy_types,
                explicit_policy_types=explicit_pt,
                ingress=ingress,
                egress=egress,
                loc=loc,
            )
        )


def load_manifests(paths: list[str], stdin_text: str | None = None) -> ClusterModel:
    cluster = ClusterModel()
    files: list[Path] = []
    for raw in paths:
        if raw == "-":
            if stdin_text is not None:
                try:
                    for doc in parse_yaml_documents(stdin_text, "<stdin>"):
                        _ingest_doc(doc, "<stdin>", cluster)
                except Exception as exc:
                    cluster.parse_errors.append(("<stdin>", str(exc)))
            continue
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in (".yaml", ".yml", ".json"):
                    files.append(child)
        elif p.is_file():
            files.append(p)
        else:
            cluster.parse_errors.append((raw, "path does not exist"))

    for f in files:
        try:
            text = f.read_text(encoding="utf-8")
            for doc in parse_yaml_documents(text, str(f)):
                _ingest_doc(doc, str(f), cluster)
        except Exception as exc:
            cluster.parse_errors.append((str(f), str(exc)))

    return cluster
