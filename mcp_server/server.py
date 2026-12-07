"""FastMCP server exposing threat-intel tools for the HoneyGuard agent."""
from __future__ import annotations

import ipaddress
import re

import fastmcp

from rag.retriever import TechniqueRetriever
from schemas.models import FirewallRule, IPReputationResult

mcp = fastmcp.FastMCP("honeyguard-threat-intel")

# Module-level retriever (lazy-initialised on first query)
_retriever: TechniqueRetriever | None = None


def _get_retriever() -> TechniqueRetriever:
    global _retriever
    if _retriever is None:
        _retriever = TechniqueRetriever()
    return _retriever


def _validate_ipv4(ip: str) -> str:
    """Validate that a string is a strictly valid IPv4 address."""
    try:
        return str(ipaddress.IPv4Address(ip))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {ip!r}") from exc


def lookup_ip_reputation(ip: str) -> IPReputationResult:
    """Look up an IP address in threat-intel feeds and return a reputation score.

    Args:
        ip: IPv4 address to look up (e.g. '203.0.113.42').

    Returns:
        IPReputationResult with score, tags, and abuse confidence.
    """
    validated_ip = _validate_ipv4(ip)

    # Deterministic stub -- in production, call AbuseIPDB / VirusTotal APIs
    octets = list(map(int, validated_ip.split(".")))
    score = min(100, (octets[0] + octets[3]) % 101)
    is_malicious = score >= 70

    return IPReputationResult(
        ip=validated_ip,
        abuse_confidence_score=score,
        is_malicious=is_malicious,
        tags=["ssh-brute-force", "scanner"] if is_malicious else [],
        country_code="CN" if is_malicious else "US",
    )


def query_mitre_technique(query: str) -> dict:
    """Retrieve MITRE ATT&CK technique details via RAG similarity search.

    Args:
        query: Natural-language description of observed attack behaviour.

    Returns:
        Dict with top matching technique ID, name, tactic, and description.
    """
    retriever = _get_retriever()
    results = retriever.retrieve(query, top_k=1)
    if not results:
        return {"error": "No matching technique found"}
    return results[0]


def generate_firewall_rule(ip: str, reason: str) -> FirewallRule:
    """Generate an iptables DROP rule to block a malicious IP.

    Args:
        ip: IPv4 address to block.
        reason: Human-readable reason for the block (logged as a comment).

    Returns:
        FirewallRule with the iptables command and metadata.
    """
    validated_ip = _validate_ipv4(ip)

    # Strip anything after shell command separators, then allowlist safe characters
    truncated_reason = re.split(r"[;|&`$\n\r]", reason, maxsplit=1)[0]
    safe_reason = re.sub(r"[^a-zA-Z0-9 \-_\.]", "", truncated_reason).strip()[:80]
    rule = f'iptables -I INPUT -s {validated_ip} -j DROP -m comment --comment "{safe_reason}"'

    return FirewallRule(
        ip=validated_ip,
        command=rule,
        reason=safe_reason,
        requires_review=True,
    )


# Register tools with the FastMCP server while keeping module-level functions callable
mcp.tool()(lookup_ip_reputation)
mcp.tool()(query_mitre_technique)
mcp.tool()(generate_firewall_rule)


if __name__ == "__main__":
    mcp.run()
