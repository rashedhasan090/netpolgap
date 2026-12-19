"""Semantic analyzer and pod-to-pod reachability replayer for Kubernetes NetworkPolicies."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from .model import (
    IMDS_IP,
    ClusterModel,
    NetworkPolicy,
    PolicyPeer,
    PolicyRule,
    SourceLoc,
    Workload,
)

SEVERITY_RANK = {"info": 1, "warn": 2, "error": 3}
DNS_PORT_NAMES = {"dns", "dns-udp", "dns-tcp", "domain"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    loc: SourceLoc
    subject: str
    message: str
    hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.loc.file,
            "line": self.loc.line,
            "subject": self.subject,
            "message": self.message,
            "hint": self.hint,
        }


@dataclass
class SideVerdict:
    direction: str
    endpoint: str
    allowed: bool
    mode: str
    selecting_policies: list[str] = field(default_factory=list)
    matched_rules: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class ReachabilityResult:
    source: str
    destination: str
    port: int | str | None
    protocol: str
    allowed: bool
    egress: SideVerdict
    ingress: SideVerdict

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "destination": self.destination,
            "port": self.port,
            "protocol": self.protocol,
            "allowed": self.allowed,
            "egress": {
                "direction": self.egress.direction,
                "endpoint": self.egress.endpoint,
                "allowed": self.egress.allowed,
                "mode": self.egress.mode,
                "selecting_policies": self.egress.selecting_policies,
                "matched_rules": self.egress.matched_rules,
                "reason": self.egress.reason,
            },
            "ingress": {
                "direction": self.ingress.direction,
                "endpoint": self.ingress.endpoint,
                "allowed": self.ingress.allowed,
                "mode": self.ingress.mode,
                "selecting_policies": self.ingress.selecting_policies,
                "matched_rules": self.ingress.matched_rules,
                "reason": self.ingress.reason,
            },
        }


def _policy_selects_workload(policy: NetworkPolicy, workload: Workload) -> bool:
    if policy.namespace != workload.namespace:
        return False
    return policy.pod_selector.matches(workload.pod_labels)


def _peer_matches_workload(
    peer: PolicyPeer,
    policy_ns: str,
    target: Workload,
    cluster: ClusterModel,
) -> bool:
    if peer.ip_block is not None and peer.pod_selector is None and peer.namespace_selector is None:
        return False
    ns_labels = cluster.get_namespace_labels(target.namespace)
    if peer.namespace_selector is not None and peer.pod_selector is not None:
        return peer.namespace_selector.matches(ns_labels) and peer.pod_selector.matches(target.pod_labels)
    if peer.namespace_selector is not None:
        return peer.namespace_selector.matches(ns_labels)
    if peer.pod_selector is not None:
        return target.namespace == policy_ns and peer.pod_selector.matches(target.pod_labels)
    return False


def _rule_allows_dns(rule: PolicyRule) -> bool:
    if rule.ports is None or len(rule.ports) == 0:
        return True
    for p in rule.ports:
        if p.port is None:
            return True
        if isinstance(p.port, int):
            if p.end_port is not None and p.end_port >= p.port:
                if p.port <= 53 <= p.end_port:
                    return True
            elif p.port == 53:
                return True
        elif isinstance(p.port, str) and p.port.lower() in DNS_PORT_NAMES:
            return True
    return False


def _is_broad_allow_rule(rule: PolicyRule) -> bool:
    if rule.peers is None:
        return True
    for peer in rule.peers:
        if peer.namespace_selector is not None and peer.namespace_selector.is_empty and peer.pod_selector is None:
            return True
        if peer.ip_block is not None and peer.ip_block.cidr in ("0.0.0.0/0", "::/0"):
            return True
    return False


def _describe_rule_breadth(rule: PolicyRule) -> str:
    if rule.peers is None:
        return "omitted from/to (allows all peers)"
    for peer in rule.peers:
        if peer.namespace_selector is not None and peer.namespace_selector.is_empty and peer.pod_selector is None:
            return "namespaceSelector: {} (allows all namespaces)"
        if peer.ip_block is not None and peer.ip_block.cidr in ("0.0.0.0/0", "::/0"):
            return f"ipBlock {peer.ip_block.cidr}"
    return "broad peer rule"


def analyze_cluster(cluster: ClusterModel, check_workloads: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    has_workloads = check_workloads and len(cluster.workloads) > 0

    for policy in cluster.policies:
        matched_workloads = [w for w in cluster.workloads if _policy_selects_workload(policy, w)]

        if has_workloads and not matched_workloads:
            findings.append(
                Finding(
                    rule_id="ORPHAN_POLICY",
                    severity="warn",
                    loc=policy.loc,
                    subject=policy.fqname,
                    message=(
                        f"NetworkPolicy podSelector ({policy.pod_selector.summary()}) matches "
                        f"0 workloads in namespace '{policy.namespace}'."
                    ),
                    hint="Verify pod template labels and namespace match, or remove the dead policy.",
                )
            )

        all_rules: list[PolicyRule] = []
        if policy.ingress:
            all_rules.extend(policy.ingress)
        if policy.egress:
            all_rules.extend(policy.egress)

        for rule in all_rules:
            if rule.peers is None:
                port_note = " on all ports" if not rule.ports else f" on {len(rule.ports)} port rule(s)"
                peer_field = "from" if rule.direction == "Ingress" else "to"
                findings.append(
                    Finding(
                        rule_id="OPEN_RULE_ALLOW_ALL",
                        severity="error",
                        loc=rule.loc,
                        subject=policy.fqname,
                        message=(
                            f"{rule.direction} rule #{rule.index + 1} omits '{peer_field}:' "
                            f"(or uses empty '{{}}'), allowing ALL {rule.direction.lower()} from/to anywhere{port_note}."
                        ),
                        hint=f"Specify explicit '{peer_field}:' peers, or use '{rule.direction.lower()}: []' to deny all.",
                    )
                )
                continue

            for idx in range(len(rule.peers) - 1):
                a = rule.peers[idx]
                b = rule.peers[idx + 1]
                a_ns_only = a.namespace_selector is not None and a.pod_selector is None and a.ip_block is None
                a_pod_only = a.pod_selector is not None and a.namespace_selector is None and a.ip_block is None
                b_ns_only = b.namespace_selector is not None and b.pod_selector is None and b.ip_block is None
                b_pod_only = b.pod_selector is not None and b.namespace_selector is None and b.ip_block is None
                if (a_ns_only and b_pod_only) or (a_pod_only and b_ns_only):
                    ns_peer = a if a_ns_only else b
                    pod_peer = b if a_ns_only else a
                    assert ns_peer.namespace_selector is not None
                    assert pod_peer.pod_selector is not None
                    findings.append(
                        Finding(
                            rule_id="AND_OR_SPLIT_PEER",
                            severity="error",
                            loc=b.loc,
                            subject=policy.fqname,
                            message=(
                                f"{rule.direction} rule #{rule.index + 1} splits namespaceSelector "
                                f"({ns_peer.namespace_selector.summary()}) and podSelector "
                                f"({pod_peer.pod_selector.summary()}) into separate list items (OR instead of AND): "
                                f"allows ALL pods in matching namespaces OR matching pods in '{policy.namespace}'."
                            ),
                            hint="Remove the leading '-' on the second selector so both keys sit in one peer item (AND).",
                        )
                    )

            for peer in rule.peers:
                if peer.ip_block is not None:
                    if peer.pod_selector is not None or peer.namespace_selector is not None:
                        findings.append(
                            Finding(
                                rule_id="IPBLOCK_WITH_SELECTOR",
                                severity="error",
                                loc=peer.loc,
                                subject=policy.fqname,
                                message=(
                                    f"{rule.direction} rule #{rule.index + 1} combines ipBlock with "
                                    f"podSelector/namespaceSelector in the same peer item, which Kubernetes forbids."
                                ),
                                hint="Place ipBlock in its own list item separate from podSelector/namespaceSelector.",
                            )
                        )
                    try:
                        cidr_net = ipaddress.ip_network(peer.ip_block.cidr, strict=False)
                    except ValueError:
                        findings.append(
                            Finding(
                                rule_id="IPBLOCK_EXCEPT_INVALID",
                                severity="error",
                                loc=peer.ip_block.loc,
                                subject=policy.fqname,
                                message=f"Invalid ipBlock CIDR '{peer.ip_block.cidr}'.",
                                hint="Use valid IPv4/IPv6 CIDR notation such as 10.0.0.0/8.",
                            )
                        )
                        cidr_net = None

                    if cidr_net is not None:
                        for ex in peer.ip_block.except_cidrs:
                            try:
                                ex_net = ipaddress.ip_network(ex, strict=False)
                            except ValueError:
                                findings.append(
                                    Finding(
                                        rule_id="IPBLOCK_EXCEPT_INVALID",
                                        severity="error",
                                        loc=peer.ip_block.loc,
                                        subject=policy.fqname,
                                        message=f"Invalid ipBlock.except CIDR '{ex}'.",
                                        hint="Use valid CIDR notation inside ipBlock.except.",
                                    )
                                )
                                continue
                            if ex_net.version != cidr_net.version or not ex_net.subnet_of(cidr_net) or ex_net == cidr_net:
                                findings.append(
                                    Finding(
                                        rule_id="IPBLOCK_EXCEPT_INVALID",
                                        severity="error",
                                        loc=peer.ip_block.loc,
                                        subject=policy.fqname,
                                        message=(
                                            f"ipBlock.except '{ex}' is not a strict subnet of "
                                            f"cidr '{peer.ip_block.cidr}'."
                                        ),
                                        hint="Each except CIDR must be a strict subset of ipBlock.cidr.",
                                    )
                                )

                        if rule.direction == "Egress" and cidr_net.version == 4 and peer.ip_block.matches_ip(IMDS_IP):
                            findings.append(
                                Finding(
                                    rule_id="EGRESS_METADATA_EXPOSED",
                                    severity="warn",
                                    loc=peer.ip_block.loc,
                                    subject=policy.fqname,
                                    message=(
                                        f"Egress ipBlock '{peer.ip_block.cidr}' permits cloud metadata endpoint "
                                        f"169.254.169.254/32 (IMDS)."
                                    ),
                                    hint="Add '169.254.169.254/32' (or '169.254.0.0/16') to ipBlock.except.",
                                )
                            )

                if has_workloads and (peer.pod_selector is not None or peer.namespace_selector is not None):
                    any_match = any(
                        _peer_matches_workload(peer, policy.namespace, w, cluster)
                        for w in cluster.workloads
                    )
                    if not any_match:
                        sel_desc = []
                        if peer.namespace_selector is not None:
                            sel_desc.append(f"ns({peer.namespace_selector.summary()})")
                        if peer.pod_selector is not None:
                            sel_desc.append(f"pod({peer.pod_selector.summary()})")
                        findings.append(
                            Finding(
                                rule_id="DEAD_PEER_SELECTOR",
                                severity="warn",
                                loc=peer.loc,
                                subject=policy.fqname,
                                message=(
                                    f"{rule.direction} rule #{rule.index + 1} peer {' & '.join(sel_desc)} "
                                    f"matches 0 workloads in the loaded manifests."
                                ),
                                hint="Check namespace/pod labels or include the peer workload manifests in the scan.",
                            )
                        )

            if has_workloads and rule.direction == "Ingress" and rule.ports and matched_workloads:
                workloads_with_ports = [w for w in matched_workloads if w.ports]
                if workloads_with_ports:
                    for pp in rule.ports:
                        if pp.port is None:
                            continue
                        matched_any_port = False
                        for w in workloads_with_ports:
                            nmap = w.named_port_map()
                            for cp in w.ports:
                                if pp.matches(cp.port, cp.protocol, nmap):
                                    matched_any_port = True
                                    break
                            if matched_any_port:
                                break
                        if not matched_any_port:
                            declared = sorted(
                                {
                                    f"{cp.port}/{cp.protocol}" + (f"({cp.name})" if cp.name else "")
                                    for w in workloads_with_ports
                                    for cp in w.ports
                                }
                            )
                            findings.append(
                                Finding(
                                    rule_id="PORT_MISMATCH",
                                    severity="warn",
                                    loc=pp.loc,
                                    subject=policy.fqname,
                                    message=(
                                        f"Ingress allows port {pp.port}/{pp.protocol}, but selected workload(s) "
                                        f"only declare containerPorts: {', '.join(declared)}."
                                    ),
                                    hint="Align NetworkPolicy port/protocol with containerPort (not Service port).",
                                )
                            )

        if not has_workloads and "Egress" in policy.policy_types and policy.egress:
            if not any(_rule_allows_dns(r) for r in policy.egress):
                findings.append(
                    Finding(
                        rule_id="EGRESS_DNS_LOCKOUT",
                        severity="warn",
                        loc=policy.loc,
                        subject=policy.fqname,
                        message=(
                            "Policy restricts Egress with explicit rules but never allows port 53 (DNS); "
                            "selected pods will fail DNS resolution unless another policy allows DNS."
                        ),
                        hint="Add an egress rule allowing UDP/TCP port 53 to kube-dns/CoreDNS.",
                    )
                )

    if has_workloads:
        for w in cluster.workloads:
            ing_policies = [p for p in cluster.policies if _policy_selects_workload(p, w) and "Ingress" in p.policy_types]
            egr_policies = [p for p in cluster.policies if _policy_selects_workload(p, w) and "Egress" in p.policy_types]

            if not ing_policies and not egr_policies:
                findings.append(
                    Finding(
                        rule_id="UNPROTECTED_WORKLOAD",
                        severity="warn",
                        loc=w.loc,
                        subject=f"{w.kind} {w.fqname}",
                        message=(
                            "Workload is selected by 0 NetworkPolicies; both Ingress and Egress "
                            "are default-allow (wide open)."
                        ),
                        hint="Add a default-deny or workload-scoped NetworkPolicy in this namespace.",
                    )
                )
            else:
                if not ing_policies:
                    findings.append(
                        Finding(
                            rule_id="UNPROTECTED_WORKLOAD",
                            severity="warn",
                            loc=w.loc,
                            subject=f"{w.kind} {w.fqname}",
                            message="Workload has Egress policy coverage but NO Ingress NetworkPolicy (Ingress is default-allow).",
                            hint="Add Ingress policy coverage or include 'Ingress' in policyTypes.",
                        )
                    )
                if not egr_policies:
                    findings.append(
                        Finding(
                            rule_id="POLICY_TYPES_GAP",
                            severity="info",
                            loc=w.loc,
                            subject=f"{w.kind} {w.fqname}",
                            message=(
                                "Workload is covered by Ingress NetworkPolicy only; Egress remains "
                                "default-allow (unrestricted outbound traffic)."
                            ),
                            hint="Add 'Egress' to policyTypes with explicit egress rules if outbound isolation is intended.",
                        )
                    )

            if egr_policies:
                all_egr_rules = [r for p in egr_policies if p.egress for r in p.egress]
                if all_egr_rules and not any(_rule_allows_dns(r) for r in all_egr_rules):
                    pnames = ", ".join(p.name for p in egr_policies)
                    findings.append(
                        Finding(
                            rule_id="EGRESS_DNS_LOCKOUT",
                            severity="warn",
                            loc=w.loc,
                            subject=f"{w.kind} {w.fqname}",
                            message=(
                                f"Egress is restricted by [{pnames}] with {len(all_egr_rules)} rule(s), "
                                f"but NO rule permits UDP/TCP port 53 (DNS resolution will fail)."
                            ),
                            hint="Allow UDP/TCP port 53 egress to kube-system/kube-dns.",
                        )
                    )

            for direction, plist in (("Ingress", ing_policies), ("Egress", egr_policies)):
                if len(plist) < 2:
                    continue
                strict_policies: list[NetworkPolicy] = []
                broad_policies: list[tuple[NetworkPolicy, str]] = []
                for p in plist:
                    rules = p.ingress if direction == "Ingress" else p.egress
                    if not rules:
                        strict_policies.append(p)
                    else:
                        broad_rule = next((r for r in rules if _is_broad_allow_rule(r)), None)
                        if broad_rule is not None:
                            broad_policies.append((p, _describe_rule_breadth(broad_rule)))
                        else:
                            strict_policies.append(p)
                if strict_policies and broad_policies:
                    strict_names = ", ".join(p.name for p in strict_policies)
                    for bp, breadth in broad_policies:
                        findings.append(
                            Finding(
                                rule_id="ADDITIVE_POLICY_BYPASS",
                                severity="warn",
                                loc=bp.loc,
                                subject=f"{w.kind} {w.fqname}",
                                message=(
                                    f"Kubernetes unions NetworkPolicies additively: '{bp.name}' ({breadth}) "
                                    f"opens {direction} on this workload despite stricter policy [{strict_names}]."
                                ),
                                hint="Narrow the broader policy's podSelector or peer rules so it does not undermine strict isolation.",
                            )
                        )

    seen: set[tuple[str, str, int, str, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.loc.file, f.loc.line, f.subject, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    unique.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.loc.file, f.loc.line, f.rule_id))
    return unique


def _resolve_endpoint(
    spec: str,
    cluster: ClusterModel,
) -> tuple[Workload | None, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    try:
        ip = ipaddress.ip_address(spec)
        return None, ip
    except ValueError:
        pass
    if "/" in spec:
        ns, name = spec.split("/", 1)
    else:
        ns, name = "default", spec
    for w in cluster.workloads:
        if w.namespace == ns and w.name == name:
            return w, None
    raise ValueError(f"Endpoint '{spec}' not found as a workload (ns/name) or valid IP address.")


def _rule_matches_connection(
    rule: PolicyRule,
    policy_ns: str,
    peer_workload: Workload | None,
    peer_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    port: int | str | None,
    proto: str,
    dest_workload: Workload | None,
    cluster: ClusterModel,
) -> bool:
    if rule.ports is not None and len(rule.ports) > 0:
        named_ports = dest_workload.named_port_map() if dest_workload else None
        if not any(pp.matches(port, proto, named_ports) for pp in rule.ports):
            return False

    if rule.peers is None:
        return True
    if len(rule.peers) == 0:
        return False
    for peer in rule.peers:
        if peer_ip is not None:
            if peer.ip_block is not None and peer.ip_block.matches_ip(peer_ip):
                return True
        elif peer_workload is not None:
            if _peer_matches_workload(peer, policy_ns, peer_workload, cluster):
                return True
    return False


def check_reachability(
    cluster: ClusterModel,
    src_spec: str,
    dst_spec: str,
    port: int | str | None = None,
    proto: str = "TCP",
) -> ReachabilityResult:
    proto = proto.upper()
    src_w, src_ip = _resolve_endpoint(src_spec, cluster)
    dst_w, dst_ip = _resolve_endpoint(dst_spec, cluster)

    if src_w is None:
        egress_verdict = SideVerdict(
            direction="Egress",
            endpoint=str(src_ip),
            allowed=True,
            mode="external-ip",
            reason="External IP source is not constrained by in-cluster Egress NetworkPolicies.",
        )
    else:
        egr_policies = [p for p in cluster.policies if _policy_selects_workload(p, src_w) and "Egress" in p.policy_types]
        if not egr_policies:
            egress_verdict = SideVerdict(
                direction="Egress",
                endpoint=src_w.fqname,
                allowed=True,
                mode="default-allow",
                reason="No Egress NetworkPolicy selects this workload (default-allow).",
            )
        else:
            matched: list[str] = []
            for p in egr_policies:
                for r in p.egress or []:
                    if _rule_matches_connection(r, p.namespace, dst_w, dst_ip, port, proto, dst_w, cluster):
                        matched.append(f"{p.fqname} egress#{r.index + 1} ({r.loc})")
            if matched:
                egress_verdict = SideVerdict(
                    direction="Egress",
                    endpoint=src_w.fqname,
                    allowed=True,
                    mode="policy-allow",
                    selecting_policies=[p.fqname for p in egr_policies],
                    matched_rules=matched,
                    reason=f"Allowed by {len(matched)} matching egress rule(s).",
                )
            else:
                egress_verdict = SideVerdict(
                    direction="Egress",
                    endpoint=src_w.fqname,
                    allowed=False,
                    mode="policy-deny",
                    selecting_policies=[p.fqname for p in egr_policies],
                    reason=f"Selected by {len(egr_policies)} Egress policy(s) but no rule matched.",
                )

    if dst_w is None:
        ingress_verdict = SideVerdict(
            direction="Ingress",
            endpoint=str(dst_ip),
            allowed=True,
            mode="external-ip",
            reason="External IP destination is not constrained by in-cluster Ingress NetworkPolicies.",
        )
    else:
        ing_policies = [p for p in cluster.policies if _policy_selects_workload(p, dst_w) and "Ingress" in p.policy_types]
        if not ing_policies:
            ingress_verdict = SideVerdict(
                direction="Ingress",
                endpoint=dst_w.fqname,
                allowed=True,
                mode="default-allow",
                reason="No Ingress NetworkPolicy selects this workload (default-allow).",
            )
        else:
            matched = []
            for p in ing_policies:
                for r in p.ingress or []:
                    if _rule_matches_connection(r, p.namespace, src_w, src_ip, port, proto, dst_w, cluster):
                        matched.append(f"{p.fqname} ingress#{r.index + 1} ({r.loc})")
            if matched:
                ingress_verdict = SideVerdict(
                    direction="Ingress",
                    endpoint=dst_w.fqname,
                    allowed=True,
                    mode="policy-allow",
                    selecting_policies=[p.fqname for p in ing_policies],
                    matched_rules=matched,
                    reason=f"Allowed by {len(matched)} matching ingress rule(s).",
                )
            else:
                ingress_verdict = SideVerdict(
                    direction="Ingress",
                    endpoint=dst_w.fqname,
                    allowed=False,
                    mode="policy-deny",
                    selecting_policies=[p.fqname for p in ing_policies],
                    reason=f"Selected by {len(ing_policies)} Ingress policy(s) but no rule matched.",
                )

    return ReachabilityResult(
        source=src_w.fqname if src_w else str(src_ip),
        destination=dst_w.fqname if dst_w else str(dst_ip),
        port=port,
        protocol=proto,
        allowed=egress_verdict.allowed and ingress_verdict.allowed,
        egress=egress_verdict,
        ingress=ingress_verdict,
    )
