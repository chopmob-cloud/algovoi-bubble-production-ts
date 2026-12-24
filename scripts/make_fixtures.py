# SPDX-License-Identifier: Apache-2.0
"""Generate cross-language test fixtures from the frozen Python reference.

Reads the pinned Bubble v1.0.0 core source (digest-checked) and the
algovoi-bubble-production Python source, then writes test/fixtures/core_vectors.json.
Run with Python 3.12 and cryptography 51.x:

    python scripts/make_fixtures.py --bubble-src C:/algo/algovoi-bubble-f4f5/src \
        --production-src C:/algo/algovoi-bubble-production/src
"""

from __future__ import annotations

import argparse
import hashlib
import base64
import json
import sys
from pathlib import Path

# Source digest over the published Bubble v1.0.0 src tree (code commit
# 84a9320, archive 417631b, tree b58f3ef; tag v1.0.0 -> tag object 81c51bc3
# -> docs-only commit 9c0b1843 whose src tree equals 84a9320) computed with
# the conftest.py algorithm (relative posix path + NUL + bytes + NUL,
# excluding __pycache__, *.pyc and *.egg-info tooling metadata). The production
# repository conftest.py pins the same core digest since the owner pin fix;
# egg-info directories are build metadata, not reference source, and a clean
# reference checkout has none.
CORE_SOURCE_SHA256 = "1f781320879b58ba07f1814a1e74a72d3f784912e267a11df0b9a796d3901000"
PRODUCTION_SOURCE_SHA256 = "c2d78847c2d9dba5dbd023cf46368c9e0006069713fc87b89066b5fdba5a8e86"


def rotation_expected_mac(new_shards: list[bytes], plan_id: str, expected_items: list[str], items: dict) -> str:
    import hmac

    key = hashlib.sha256(
        b"bubble-production-rotation-expected-v1|" + b"|".join(new_shards)
    ).digest()
    ordered = {
        item_id: {field: items[item_id][field] for field in ("habitat", "new_blob", "old_blob")}
        for item_id in sorted(items)
    }
    payload = json.dumps(
        {"expected_items": sorted(expected_items), "items": ordered, "plan_id": plan_id},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def core_source_digest(root: Path) -> str:
    digest = hashlib.sha256()
    paths = [
        p
        for p in root.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
    ]
    for path in sorted(paths, key=lambda item: item.relative_to(root).as_posix()):
        rel = path.relative_to(root).as_posix()
        if any(part.endswith(".egg-info") for part in path.relative_to(root).parts):
            continue
        digest.update(rel.encode("utf-8") + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bubble-src", required=True)
    parser.add_argument("--production-src", required=True)
    parser.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "test" / "fixtures" / "core_vectors.json"))
    args = parser.parse_args()
    out = Path(args.out)

    bubble_src = Path(args.bubble_src).resolve()
    production_src = Path(args.production_src).resolve()
    digest = core_source_digest(bubble_src)
    if digest != CORE_SOURCE_SHA256:
        raise SystemExit(f"core source digest mismatch: {digest}")
    production_digest = core_source_digest(production_src)
    if production_digest != PRODUCTION_SOURCE_SHA256:
        raise SystemExit(f"production source digest mismatch: {production_digest}")
    for p in (str(production_src), str(bubble_src)):
        if p in sys.path:
            sys.path.remove(p)
        sys.path.insert(0, p)

    import sats_canon
    import bubble_life as BL
    import era_kdf as EK
    import shamir_split as SS
    import era_custody as EC
    import epoch_store as ES
    import era_verify as EV
    import chain_context as CC
    import sign_binding as SB
    import production_common as PC

    fixtures: dict = {"core_source_sha256": CORE_SOURCE_SHA256}

    # canonical JSON
    canon_samples = [
        {"z": 1, "a": [True, False, None, "hello", 'he said "hi"'], "n": {"x": [1, 2, 3]}},
        {"b": 2, "a": 1, "\u00e9": "e\u0301", "\U0001F600": 3, "\ue000": 4},
        {"nested": {"list": [{"k": "v"}, [], {}], "int": 1234567890}},
        {"space": "tab\tnewline\n", "ctrl": "\u0001\u001f\u007f"},
        {},
    ]
    fixtures["canon"] = [
        {"input": sample, "dumps": sats_canon.dumps(sample)} for sample in canon_samples
    ]

    # era_kdf
    secret = bytes(range(32))
    habitat = hashlib.sha256(b"habitat-1").digest()
    ct = hashlib.sha256(b"ct-1").digest()
    derived = EK.derive_era_key(
        secret,
        suite_id="bubble-production-v1",
        era=7,
        habitat_digest=habitat,
        mlkem_ct_digest=ct,
        purpose="era",
    )
    step = EK.ratchet_step(bytes(range(32)), 9, "era")
    fixtures["era_kdf"] = {
        "secret": secret.hex(),
        "habitat_digest": habitat.hex(),
        "mlkem_ct_digest": ct.hex(),
        "derive": {"suite_id": "bubble-production-v1", "era": 7, "purpose": "era", "out": derived.hex()},
        "ratchet_step": {"prev": bytes(range(32)).hex(), "era": 9, "purpose": "era", "out": step.hex()},
    }

    # bubble_life
    seed = bytes(range(32))
    key3 = BL.key_at(seed, 3)
    seal_key = BL.key_at(seed, 7)
    habitat_bytes = b"hab-1"
    blob = BL.seal(seal_key, b"sealed message", epoch=7, habitat=habitat_bytes)
    fixtures["bubble_life"] = {
        "seed": seed.hex(),
        "key_at": {"3": key3.hex()},
        "seal": {
            "key": seal_key.hex(),
            "epoch": 7,
            "habitat": habitat_bytes.hex(),
            "plaintext": b"sealed message".hex(),
            "blob": blob.hex(),
        },
    }

    # sign_binding
    classical_seed = bytes(range(32))
    pqc_seed = bytes(range(32, 64))
    ed_priv = SB.Ed25519PrivateKey.from_private_bytes(classical_seed)
    pqc_priv = SB.pqc_key_from_seed(pqc_seed)
    fixtures["sign_binding"] = {
        "classical_seed": classical_seed.hex(),
        "pqc_seed": pqc_seed.hex(),
        "classical_public": ed_priv.public_key().public_bytes_raw().hex(),
        "pqc_public": pqc_priv.public_key().public_bytes_raw().hex(),
        "context": SB.context_string(suite_id="bubble-production-v1", era=7),
    }

    # production_common signed statement
    keypair = PC.HybridKeyPair.from_private_seeds(classical_seed, pqc_seed)
    payload = {"action": "seal", "era": 7, "message": "hello", "n": 3}
    statement = PC.sign_payload(keypair, payload, era=7)
    fixtures["production_common"] = {
        "suite_id": PC.PRODUCTION_SUITE,
        "classical_seed": classical_seed.hex(),
        "pqc_seed": pqc_seed.hex(),
        "public": keypair.public.to_dict(),
        "statement": statement,
        "payload_digest": PC.payload_digest(payload),
    }

    # era_custody (2-of-3 split of a fixed root)
    root = bytes(range(64, 96))
    parts = EC.split_root(root, threshold=2, shares=3)
    fixtures["era_custody"] = {
        "root": root.hex(),
        "shards": [s.hex() for s in parts["shards"]],
        "metadata": parts["metadata"],
    }
    fixtures["shamir_commitment"] = SS.commitment(parts["shards"][0])

    # chain_context habitat digests
    fixtures["chain_context"] = {
        "evm_sepolia": CC.make_habitat_digest_evm(11155111, "sepolia").hex(),
        "evm_ethereum": CC.make_habitat_digest_evm(1, "ethereum").hex(),
        "named_near": CC.make_habitat_digest_named("near:mainnet").hex(),
    }

    # epoch_store fixture written by the Python reference for the port to open
    import shutil

    out_dir = out.parent
    store_dir = out_dir / "epoch_store_fixture"
    if store_dir.exists():
        shutil.rmtree(store_dir)
    fixture_vault = bytes(range(32))
    store = ES.EpochStore(str(store_dir), window=3)
    for era in range(1, 5):
        store.put(era, bytes([era]) * 32, vault_key=fixture_vault)
    destroyed = store.prune(5, vault_key=fixture_vault)
    fixtures["epoch_store"] = {
        "dir": "epoch_store_fixture",
        "window": 3,
        "vault_key": fixture_vault.hex(),
        "keys": {str(e): (bytes([e]) * 32).hex() for e in (2, 3, 4)},
        "destroyed": destroyed,
        "eras": store.eras(),
    }

    # era_verify demo seal in a Python-created store
    ev_dir = out_dir / "era_verify_store"
    if ev_dir.exists():
        shutil.rmtree(ev_dir)
    record = EV.make_demo_seal(str(ev_dir))
    fixtures["era_verify"] = {
        "demo_era": EV.DEMO_ERA,
        "demo_vault_key": EV.DEMO_VAULT_KEY.hex(),
        "demo_habitat": EV.DEMO_HABITAT.hex(),
        "demo_message": EV.DEMO_MESSAGE.hex(),
        "record": record,
        "store_dir": "era_verify_store",
    }

    # germline_soma: rotation approval and veto from deterministic seeds
    import germline_soma as GS

    germ_keypair = PC.HybridKeyPair.from_private_seeds(classical_seed, pqc_seed)
    germline = GS.create_germline(germ_keypair)
    soma_root = bytes(range(32))
    new_soma_root = bytes(range(32, 64))
    soma = GS.create_soma(soma_root, era=3, generation=2)
    approval = GS.approve_rotation(germline, soma, new_soma_root, reason="rotating the soma")
    rotated = GS.apply_rotation(soma, approval, new_soma_root, germline.public)
    veto_action = hashlib.sha256(b"action-1").hexdigest()
    veto = GS.sign_veto(germline, action_digest=veto_action, era=3, reason="veto action")
    fixtures["germline_soma"] = {
        "germline_public": germline.public.to_dict(),
        "soma_root": soma_root.hex(),
        "generation": 2,
        "era": 3,
        "commitment": soma.commitment,
        "era_key": soma.era_key().hex(),
        "new_root": new_soma_root.hex(),
        "approval": approval,
        "approval_digest": GS.approval_digest(approval),
        "rotated": {
            "generation": rotated.generation,
            "era": rotated.era,
            "commitment": rotated.commitment,
            "era_key": rotated.era_key().hex(),
        },
        "veto": veto,
        "veto_action_digest": veto_action,
    }

    # amphibious_quorum: request, approvals from deterministic keys and foam reports
    import amphibious_quorum as AQ

    aq_keys = {
        "water-1": PC.HybridKeyPair.from_private_seeds(bytes([1]) * 32, bytes([101]) * 32),
        "air-1": PC.HybridKeyPair.from_private_seeds(bytes([2]) * 32, bytes([102]) * 32),
        "water-2": PC.HybridKeyPair.from_private_seeds(bytes([3]) * 32, bytes([103]) * 32),
    }
    aq_approvers = [
        AQ.Approver("water-1", "dom-a", "water", aq_keys["water-1"].public),
        AQ.Approver("air-1", "dom-b", "air", aq_keys["air-1"].public),
        AQ.Approver("water-2", "dom-b", "water", aq_keys["water-2"].public),
    ]
    aq_registry = {a.approver_id: a for a in aq_approvers}
    aq_request = AQ.create_request(
        request_id="req-1",
        action_digest=hashlib.sha256(b"action-1").hexdigest(),
        era=5,
        nonce="nonce-1",
    )
    aq_approvals = [
        AQ.sign_approval(aq_approvers[0], aq_keys["water-1"], aq_request),
        AQ.sign_approval(aq_approvers[1], aq_keys["air-1"], aq_request),
    ]
    aq_decision = AQ.evaluate_quorum(aq_request, aq_approvals, aq_registry, threshold=2)
    aq_water_only = AQ.evaluate_quorum(aq_request, [aq_approvals[0]], aq_registry, threshold=2)
    aq_foam_ok = AQ.assess_foam_margin({"dom-a": 0.4, "dom-b": 0.35, "dom-c": 0.25}, threshold=0.6)
    aq_foam_coarse = AQ.assess_foam_margin({"dom-a": 0.7, "dom-b": 0.3}, threshold=0.6)
    aq_foam_short = AQ.assess_foam_margin({"dom-a": 0.2, "dom-b": 0.2}, threshold=0.6)

    def _report(r: AQ.FoamReport) -> dict:
        return {
            "ok": r.ok,
            "reasons": list(r.reasons),
            "total": r.total,
            "distinct_domains": r.distinct_domains,
            "max_domain_weight": r.max_domain_weight,
            "domains_to_threshold": r.domains_to_threshold,
            "margin": r.margin,
        }

    def _decision(d: AQ.QuorumDecision) -> dict:
        return {
            "ok": d.ok,
            "reasons": list(d.reasons),
            "approvers": list(d.approvers),
            "domains": list(d.domains),
            "phases": list(d.phases),
        }

    fixtures["amphibious_quorum"] = {
        "keys": {
            name: {
                "classical_seed": (bytes([i + 1]) * 32).hex(),
                "pqc_seed": (bytes([101 + i]) * 32).hex(),
                "public": kp.public.to_dict(),
            }
            for i, (name, kp) in enumerate(aq_keys.items())
        },
        "approvers": [
            {
                "approver_id": a.approver_id,
                "domain": a.domain,
                "phase": a.phase,
                "public": a.public.to_dict(),
            }
            for a in aq_approvers
        ],
        "request": aq_request,
        "approvals": aq_approvals,
        "decision": _decision(aq_decision),
        "water_only_decision": _decision(aq_water_only),
        "foam_ok": _report(aq_foam_ok),
        "foam_coarse": _report(aq_foam_coarse),
        "foam_short": _report(aq_foam_short),
    }

    # surfacing: records, burst receipts and a monitor evaluation
    import surfacing as SF

    sf_kp = PC.HybridKeyPair.from_private_seeds(bytes([7]) * 32, bytes([107]) * 32)
    sf_commit = hashlib.sha256(b"share-1").hexdigest()
    sf_cust = SF.Custodian("cust-1", "dom-a", sf_commit, sf_kp.public)
    sf_record = SF.make_surfacing_record(sf_cust, sf_kp, era=5, counter=1)
    sf_record2 = SF.make_surfacing_record(sf_cust, sf_kp, era=5, counter=2)
    sf_burst = SF.make_burst_receipt(sf_cust, sf_kp, era=5, last_counter=2, reason="authority ended")
    sf_monitor = SF.SurfacingMonitor([sf_cust])
    sf_anchor_calls = []

    def _anchor(digest: str) -> dict:
        sf_anchor_calls.append(digest)
        return {"digest": digest, "anchor_id": "anchor-1"}

    sf_digest = sf_monitor.submit(sf_record, anchor=_anchor)
    sf_report = sf_monitor.evaluate(era=5)
    sf_report_later = sf_monitor.evaluate(era=6)
    fixtures["surfacing"] = {
        "key": {
            "classical_seed": (bytes([7]) * 32).hex(),
            "pqc_seed": (bytes([107]) * 32).hex(),
            "public": sf_kp.public.to_dict(),
        },
        "custodian": {
            "custodian_id": "cust-1",
            "domain": "dom-a",
            "share_commitment": sf_commit,
            "public": sf_kp.public.to_dict(),
        },
        "record": sf_record,
        "record2": sf_record2,
        "burst": sf_burst,
        "digest": sf_digest,
        "anchor_calls": sf_anchor_calls,
        "report": {
            "era": sf_report.era,
            "ok": sf_report.ok,
            "surfaced": list(sf_report.surfaced),
            "missing": list(sf_report.missing),
            "quarantined": list(sf_report.quarantined),
            "requires_rotation": sf_report.requires_rotation,
            "shares_destroyed": sf_report.shares_destroyed,
            "destruction_independent": sf_report.destruction_independent,
        },
        "report_later": {
            "era": sf_report_later.era,
            "ok": sf_report_later.ok,
            "surfaced": list(sf_report_later.surfaced),
            "missing": list(sf_report_later.missing),
            "quarantined": list(sf_report_later.quarantined),
            "requires_rotation": sf_report_later.requires_rotation,
            "shares_destroyed": sf_report_later.shares_destroyed,
            "destruction_independent": sf_report_later.destruction_independent,
        },
        "burst_valid": SF.verify_burst_receipt(sf_burst, sf_cust, expected_era=5),
    }

    # production_profile: valid profile/topology plus refusal scenarios
    import copy as _copy
    import production_profile as PP

    def _pp_share(share_id, custodian_id, domain, host, provider, unlock_factor_id, salt_byte, nonce_byte):
        return {
            "share_id": share_id,
            "custodian_id": custodian_id,
            "domain": domain,
            "host": host,
            "provider": provider,
            "unlock_factor_id": unlock_factor_id,
            "envelope": {
                "version": 1,
                "kdf": "argon2id",
                "kdf_floor": 19,
                "kdf_ceiling": 21,
                "salt": f"{salt_byte:02x}" * 32,
                "nonce": f"{nonce_byte:02x}" * 12,
            },
        }

    def _pp_profile():
        return {
            "schema": PP.PROFILE_SCHEMA,
            "version": 1,
            "threshold": {"k": 3, "n": 3, "min_domains": 3},
            "providers": [
                {
                    "id": f"p{i}",
                    "kind": "remote_worker",
                    "sandbox_only": False,
                    "in_process": False,
                    "hardware": False,
                    "hardware_verifier": None,
                }
                for i in (1, 2, 3)
            ],
            "broker": {
                "endpoint": "unix:///run/bubble/broker.sock",
                "transport": "unix",
                "authentication": "peer_credentials",
                "caller_allowlist": ["app-a", "app-b"],
                "pinned_key_fingerprint": "ab" * 32,
                "host": "h-broker",
                "envelopes_held": 0,
                "unlock_factors_held": 0,
            },
            "audit": {
                "sink": "https://audit.example/sink",
                "reachable": True,
                "append_only": True,
                "signed": True,
            },
            "anchor": {
                "endpoint": "tls://anchor.example:8443",
                "host": "h-anchor",
                "reachable": True,
                "independent_host": True,
                "key_id": "anchor-1",
            },
            "files": [
                {"path": "/etc/bubble/key", "mode": "0600", "private_material": True}
            ],
            "deployment": {
                "mode": "production",
                "platform": "linux",
                "project_root": "/srv/bubble/app",
            },
            "optional_controls": [],
        }

    def _pp_topology():
        return {
            "schema": PP.TOPOLOGY_SCHEMA,
            "version": 1,
            "domain_aliases": {},
            "shares": [
                _pp_share("s1", "c1", "d1", "h1", "p1", "u1", 0x11, 0xA1),
                _pp_share("s2", "c2", "d2", "h2", "p2", "u2", 0x22, 0xA2),
                _pp_share("s3", "c3", "d3", "h3", "p3", "u3", 0x33, 0xA3),
            ],
        }

    pp_scenarios = {}

    def _pp_scenario(name, mutate_profile=None, mutate_topology=None):
        prof = _pp_profile()
        topo = _pp_topology()
        if mutate_profile is not None:
            mutate_profile(prof)
        if mutate_topology is not None:
            mutate_topology(topo)
        report = PP.validate_production_profile(prof, topo)
        pp_scenarios[name] = {
            "profile": prof,
            "topology": topo,
            "ok": report.ok,
            "refusals": list(report.refusals),
        }

    _pp_scenario("valid")
    _pp_scenario("audit_unreachable", lambda p: p["audit"].__setitem__("reachable", False))
    _pp_scenario("audit_insecure", lambda p: p["audit"].__setitem__("sink", "http://audit.example/sink"))
    _pp_scenario("audit_sink_missing", lambda p: p["audit"].__setitem__("sink", ""))
    _pp_scenario("anchor_not_independent", lambda p: p["anchor"].__setitem__("independent_host", False))
    _pp_scenario("anchor_key_missing", lambda p: p["anchor"].__setitem__("key_id", ""))
    _pp_scenario(
        "anchor_endpoint_invalid",
        lambda p: p["anchor"].__setitem__("endpoint", "https://"),
    )
    _pp_scenario("anchor_on_custodian_host", lambda p: p["anchor"].__setitem__("host", "h1"))
    _pp_scenario("anchor_on_broker_host", lambda p: p["anchor"].__setitem__("host", "h-broker"))
    _pp_scenario("threshold_n4", lambda p: p["threshold"].__setitem__("n", 4))
    _pp_scenario("min_domains_below", lambda p: p["threshold"].__setitem__("min_domains", 2))
    _pp_scenario("diagnostic", lambda p: p["deployment"].__setitem__("mode", "read_only_diagnostic"))
    _pp_scenario("windows_platform", lambda p: p["deployment"].__setitem__("platform", "windows"))
    _pp_scenario("unpinned_broker_key", lambda p: p["broker"].__setitem__("pinned_key_fingerprint", ""))
    _pp_scenario("broker_unauthenticated", lambda p: p["broker"].__setitem__("authentication", "none"))
    _pp_scenario(
        "broker_transport_mismatch",
        lambda p: p["broker"].__setitem__("endpoint", "tls://broker.example:8443"),
    )
    _pp_scenario("empty_allowlist", lambda p: p["broker"].__setitem__("caller_allowlist", []))
    _pp_scenario(
        "duplicate_caller", lambda p: p["broker"].__setitem__("caller_allowlist", ["app-a", "app-a"])
    )
    _pp_scenario("broker_holds_k_envelopes", lambda p: p["broker"].__setitem__("envelopes_held", 3))
    _pp_scenario(
        "broker_holds_k_unlock", lambda p: p["broker"].__setitem__("unlock_factors_held", 4)
    )
    _pp_scenario("broker_on_custodian_host", lambda p: p["broker"].__setitem__("host", "h1"))
    _pp_scenario("local_broker_kind", lambda p: p["providers"][0].__setitem__("kind", "local_broker"))
    _pp_scenario("sandbox", lambda p: p["providers"][0].__setitem__("sandbox_only", True))
    _pp_scenario("in_process", lambda p: p["providers"][0].__setitem__("in_process", True))
    _pp_scenario("hardware_without_verifier", lambda p: p["providers"][0].__setitem__("hardware", True))
    _pp_scenario(
        "hardware_verifier_not_independent",
        lambda p: p["providers"][0].update({"hardware": True, "hardware_verifier": "p1"}),
    )
    _pp_scenario(
        "hardware_ok",
        lambda p: p["providers"][0].update({"hardware": True, "hardware_verifier": "attestor-1"}),
    )
    _pp_scenario(
        "private_file_permissions",
        lambda p: p["files"][0].__setitem__("mode", "0640"),
    )
    _pp_scenario(
        "private_file_in_project_tree",
        lambda p: p["files"][0].__setitem__("path", "/srv/bubble/app/keys/key.pem"),
    )
    _pp_scenario(
        "alias_fold",
        mutate_topology=lambda t: (
            t.__setitem__("domain_aliases", {"d1-alias": "d1"}),
            t["shares"].__setitem__(1, _pp_share("s2", "c2", "d1-alias", "h1", "p2", "u2", 0x22, 0xA2)),
            t["shares"].__setitem__(2, _pp_share("s3", "c3", "d2", "h2", "p3", "u3", 0x33, 0xA3)),
        ),
    )
    _pp_scenario(
        "host_shared_between_domains",
        mutate_topology=lambda t: t["shares"].__setitem__(
            1, _pp_share("s2", "c2", "d2", "h1", "p2", "u2", 0x22, 0xA2)
        ),
    )
    _pp_scenario(
        "domain_spans_hosts",
        mutate_topology=lambda t: t["shares"].__setitem__(
            2, _pp_share("s3", "c3", "d1", "h2", "p3", "u3", 0x33, 0xA3)
        ),
    )
    _pp_scenario(
        "duplicate_salt",
        mutate_topology=lambda t: t["shares"][1]["envelope"].__setitem__(
            "salt", t["shares"][0]["envelope"]["salt"]
        ),
    )
    _pp_scenario(
        "duplicate_nonce",
        mutate_topology=lambda t: t["shares"][1]["envelope"].__setitem__(
            "nonce", t["shares"][0]["envelope"]["nonce"]
        ),
    )
    _pp_scenario(
        "unknown_provider",
        mutate_topology=lambda t: t["shares"][0].__setitem__("provider", "p9"),
    )
    _pp_scenario(
        "provider_concentration",
        mutate_topology=lambda t: [s.__setitem__("provider", "p1") for s in t["shares"]],
    )
    _pp_scenario(
        "host_concentration_k2",
        mutate_profile=lambda p: p["threshold"].update({"k": 2, "min_domains": 2}),
        mutate_topology=lambda t: t["shares"].__setitem__(
            2, _pp_share("s3", "c3", "d1", "h1", "p3", "u3", 0x33, 0xA3)
        ),
    )

    fixtures["production_profile"] = {
        "profile": _pp_profile(),
        "topology": _pp_topology(),
        "scenarios": pp_scenarios,
        "assert_message_example": None,
    }
    try:
        PP.assert_production_ready(
            pp_scenarios["audit_unreachable"]["profile"],
            pp_scenarios["audit_unreachable"]["topology"],
        )
    except PP.ProductionPolicyError as exc:
        fixtures["production_profile"]["assert_message_example"] = str(exc)

    # era_vault: sealed blob from the era_custody shares, then destruction
    import era_vault as EVault

    ev_vault_dir = out_dir / "era_vault_store"
    if ev_vault_dir.exists():
        shutil.rmtree(ev_vault_dir)
    ev_root = bytes(range(64, 96))
    ev_parts = EC.split_root(ev_root, threshold=2, shares=3)
    ev_habitat = hashlib.sha256(b"vault-habitat-1").digest()
    ev_plaintext = b"vault secret"
    ev_vault_key = EVault.vault_key_from_shares(
        shards=ev_parts["shards"], metadata=ev_parts["metadata"], habitat=ev_habitat
    )
    ev_blob = EVault.seal_with_shares(
        ev_plaintext,
        store_path=str(ev_vault_dir),
        shards=ev_parts["shards"],
        metadata=ev_parts["metadata"],
        era=4,
        habitat=ev_habitat,
    )
    ev_opened = EVault.open_with_shares(
        ev_blob,
        store_path=str(ev_vault_dir),
        shards=ev_parts["shards"],
        metadata=ev_parts["metadata"],
        era=4,
        habitat=ev_habitat,
    )
    assert ev_opened == ev_plaintext
    # A second era is sealed and kept intact so the port can open a
    # Python-sealed blob from a copied store.
    ev_plaintext5 = b"vault secret two"
    ev_blob5 = EVault.seal_with_shares(
        ev_plaintext5,
        store_path=str(ev_vault_dir),
        shards=ev_parts["shards"],
        metadata=ev_parts["metadata"],
        era=5,
        habitat=ev_habitat,
    )
    ev_destroyed = EVault.destroy_era(
        store_path=str(ev_vault_dir),
        shards=ev_parts["shards"],
        metadata=ev_parts["metadata"],
        era=4,
        habitat=ev_habitat,
    )
    ev_destroyed_again = EVault.destroy_era(
        store_path=str(ev_vault_dir),
        shards=ev_parts["shards"],
        metadata=ev_parts["metadata"],
        era=4,
        habitat=ev_habitat,
    )
    ev_open_after: str | None = None
    try:
        EVault.open_with_shares(
            ev_blob,
            store_path=str(ev_vault_dir),
            shards=ev_parts["shards"],
            metadata=ev_parts["metadata"],
            era=4,
            habitat=ev_habitat,
        )
    except EVault.EraVaultError as exc:
        ev_open_after = str(exc)
    fixtures["era_vault"] = {
        "dir": "era_vault_store",
        "era": 4,
        "habitat": ev_habitat.hex(),
        "vault_key": ev_vault_key.hex(),
        "plaintext": ev_plaintext.hex(),
        "blob": ev_blob.hex(),
        "era_keep": 5,
        "plaintext_keep": ev_plaintext5.hex(),
        "blob_keep": ev_blob5.hex(),
        "destroyed": ev_destroyed,
        "destroyed_again": ev_destroyed_again,
        "open_after_destroy": ev_open_after,
    }

    # era_production_flow: the complete 23-check flow report
    import era_production_flow as EF

    ef_report = EF.run_era_flow(_pp_profile())
    ef_errors = {}
    for name, kwargs in (
        ("empty_habitat", {"habitat": b""}),
        ("empty_payload", {"payload": b""}),
        ("era_zero", {"era": 0}),
    ):
        try:
            EF.run_era_flow(_pp_profile(), **kwargs)
        except EF.EraFlowError as exc:
            ef_errors[name] = str(exc)
    ef_low = _pp_profile()
    ef_low["threshold"] = {"k": 1, "n": 2, "min_domains": 1}
    try:
        EF.run_era_flow(ef_low)
    except EF.EraFlowError as exc:
        ef_errors["threshold_below_two"] = str(exc)
    try:
        EF.assert_era_flow(None)
    except EF.EraFlowError as exc:
        ef_errors["assert_invalid"] = str(exc)
    fixtures["era_production_flow"] = {
        "report": ef_report.to_dict(),
        "errors": ef_errors,
    }

    # signer_adapter, composite_signer and key_store fixtures
    import signer_adapter as SA
    import composite_signer as CS
    import key_store as KS

    sa_kp = PC.HybridKeyPair.from_private_seeds(bytes(range(32)), bytes(range(32, 64)))
    sw = SA.SoftwareSigner("key-1", sa_kp, key_version="2")
    sw_stmt = sw.sign(b"sign me")
    fixtures["signer_adapter"] = {
        "key_id": "key-1",
        "key_version": "2",
        "algorithm_id": sw.algorithm_id,
        "message": b"sign me".hex(),
        "statement": sw_stmt,
        "public": sw.public.to_dict(),
        "classical_seed": bytes(range(32)).hex(),
        "pqc_seed": bytes(range(32, 64)).hex(),
    }

    class _FlowBackend:
        def __init__(self, kp, half):
            self.kp = kp
            self.half = half

        def capability(self, key_ref, role):
            return isinstance(key_ref, SA.KeyRef) and role == self.half

        def health(self):
            return True

        def public_bytes(self, key_ref):
            if self.half == "classical":
                return self.kp._classical.public_key().public_bytes_raw()
            return self.kp._pqc.public_key().public_bytes_raw()

        def sign(self, key_ref, message):
            if self.half == "classical":
                return self.kp._classical.sign(message)
            return self.kp._pqc.sign(message)

    c_kp = PC.HybridKeyPair.from_private_seeds(bytes(range(32, 64)), bytes(range(64, 96)))
    classical_half = CS.PKCS11SigningHalf(_FlowBackend(c_kp, "classical"), SA.KeyRef("comp-1"))
    pqc_half = CS.KmsSigningHalf(_FlowBackend(c_kp, "pqc"), SA.KeyRef("comp-1"))
    comp = CS.CompositeHybridSigner("comp-1", classical_half, pqc_half)
    comp_stmt = comp.sign(b"composite message")
    fixtures["composite_signer"] = {
        "message": b"composite message".hex(),
        "statement": comp_stmt,
        "public": comp.public.to_dict(),
        "statement_valid": PC.verify_signed_statement(comp_stmt, comp.public, expected_era=0),
        "classical_seed": bytes(range(32, 64)).hex(),
        "pqc_seed": bytes(range(64, 96)).hex(),
    }

    import tempfile as _tempfile

    ks_tmp = Path(_tempfile.mkdtemp(prefix="bubble-ks-"))
    try:
        ks_saved = ks_tmp / "key.json"
        KS.save_hybrid_keypair(sa_kp, str(ks_saved))
        ks_bytes = ks_saved.read_bytes()
    finally:
        shutil.rmtree(ks_tmp, ignore_errors=True)
    ks_fixture_path = out_dir / "key_store_fixture.json"
    ks_fixture_path.write_bytes(ks_bytes)
    fixtures["key_store"] = {
        "file": "key_store_fixture.json",
        "public": sa_kp.public.to_dict(),
        "classical_seed": bytes(range(32)).hex(),
        "pqc_seed": bytes(range(32, 64)).hex(),
        "bytes": ks_bytes.decode("utf-8"),
    }

    # production_metrics, witness and audit_log fixtures
    import production_metrics as PM
    import witness as W
    import audit_log as AL

    pm = PM.ProductionMetrics()
    pm.inc("broker_refusals_total", 2, reason="bad_auth")
    pm.inc("broker_refusals_total", 1)
    pm.inc("anchor_failures_total", 1, reason="anchor_failure")
    pm.set_value("clock_skew_seconds", 1.5)
    pm.set_value("ceremony_latency_seconds", 2.0)
    pm.set_value("audit_backlog_records", 3, reason="rate_limit")
    pm_errors = {}
    for name, fn in (
        ("unknown", lambda: pm.inc("nope")),
        ("counter_set", lambda: pm.set_value("broker_refusals_total", 1)),
        ("gauge_inc", lambda: pm.inc("clock_skew_seconds")),
        ("bad_reason", lambda: pm.inc("broker_refusals_total", 1, reason="secret")),
        ("negative", lambda: pm.inc("broker_refusals_total", -1)),
        ("bad_value", lambda: pm.set_value("clock_skew_seconds", float("nan"))),
    ):
        try:
            fn()
        except PM.MetricsError as exc:
            pm_errors[name] = str(exc)
    fixtures["production_metrics"] = {"render": pm.render_prometheus(), "errors": pm_errors}

    w_kp = PC.HybridKeyPair.from_private_seeds(bytes(range(32)), bytes(range(32, 64)))
    w_dir = out_dir / "witness"
    if w_dir.exists():
        shutil.rmtree(w_dir)
    w = W.Witness(w_kp, str(w_dir / "state.json"), host="h-witness", broker_host="h-broker")
    d1 = "1" * 64
    d2 = "2" * 64
    r1 = w.anchor("s1", 1, d1)
    r1_again = w.anchor("s1", 1, d1)
    assert r1_again["statement"] == r1["statement"]
    w_errors = {}
    for name, call in (
        ("conflict", lambda: w.anchor("s1", 1, d2)),
        ("gap", lambda: w.anchor("s1", 3, d2)),
        ("bad_seq", lambda: w.anchor("s1", 0, d1)),
        ("bad_digest", lambda: w.anchor("s1", 2, "zz" * 32)),
        ("genesis", lambda: w.anchor("s2", 2, d1)),
    ):
        try:
            call()
        except W.WitnessError as exc:
            w_errors[name] = str(exc)
    r2 = w.anchor("s1", 2, d2)
    fixtures["witness"] = {
        "state_file": "witness/state.json",
        "stream": "s1",
        "first_receipt": r1,
        "head": w.head("s1"),
        "verify_first": W.verify_receipt(r1, w_kp.public),
        "errors": w_errors,
        "classical_seed": bytes(range(32)).hex(),
        "pqc_seed": bytes(range(32, 64)).hex(),
    }

    al_dir = out_dir / "audit"
    if al_dir.exists():
        shutil.rmtree(al_dir)
    al_dir.mkdir(parents=True, exist_ok=True)
    al_path = al_dir / "audit.jsonl"
    al_w = W.Witness(al_kp := w_kp, str(al_dir / "witness.json"), host="h-witness", broker_host="h-broker")
    ticks = iter([1000, 1001, 1002])
    al_log = AL.AuditLog(
        str(al_path),
        al_kp,
        anchor=al_w.anchor,
        anchor_public=al_w.public,
        stream_id="broker-audit",
        clock=lambda: next(ticks),
    )
    al_log.append(
        record_type="broker_request",
        caller="app-a",
        operation="sign",
        key_id="key-1",
        algorithm=PC.PRODUCTION_SUITE,
        request_digest="a" * 64,
        outcome="ok",
        message_digest="b" * 64,
    )
    al_log.append(
        record_type="broker_request",
        caller="app-b",
        operation="sign",
        key_id="key-1",
        algorithm=PC.PRODUCTION_SUITE,
        request_digest="c" * 64,
        outcome="refused",
    )
    al_head = al_log.head()
    al_records = al_log.verify()
    al_errors = {}
    try:
        al_log.append(
            record_type="Bad-Type",
            caller="app-a",
            operation="sign",
            key_id="key-1",
            algorithm=PC.PRODUCTION_SUITE,
            request_digest="a" * 64,
            outcome="ok",
        )
    except AL.AuditError as exc:
        al_errors["bad_record_type"] = str(exc)

    import tempfile as _tf
    al_tmp = Path(_tf.mkdtemp(prefix="bubble-al-"))
    try:
        fail_path = al_tmp / "fail.jsonl"
        fail_log = AL.AuditLog(
            str(fail_path),
            al_kp,
            anchor=lambda s, q, d: (_ for _ in ()).throw(RuntimeError("anchor down")),
            anchor_verifier=lambda r: True,
            stream_id="broker-audit",
            clock=lambda: 1234,
        )
        try:
            fail_log.append(
                record_type="broker_request",
                caller="app-a",
                operation="sign",
                key_id="key-1",
                algorithm=PC.PRODUCTION_SUITE,
                request_digest="a" * 64,
                outcome="ok",
            )
        except AL.AuditAnchorError as exc:
            al_errors["anchor_failed"] = str(exc)
        al_errors["anchor_fail_size"] = fail_path.stat().st_size if fail_path.exists() else 0
        al_errors["anchor_fail_head"] = fail_log.head()[0]
        tampered_path = al_tmp / "tampered.jsonl"
        tampered_path.write_bytes(al_path.read_bytes().replace(b'"sequence": 2', b'"sequence": 3'))
        try:
            AL.AuditLog(
                str(tampered_path),
                al_kp,
                anchor=al_w.anchor,
                anchor_public=al_w.public,
                stream_id="broker-audit",
            )
        except AL.AuditError as exc:
            al_errors["tampered"] = str(exc)
    finally:
        shutil.rmtree(al_tmp, ignore_errors=True)
    fixtures["audit_log"] = {
        "dir": "audit",
        "log": "audit/audit.jsonl",
        "witness_state": "audit/witness.json",
        "stream_id": "broker-audit",
        "head": list(al_head),
        "records": al_records,
        "errors": al_errors,
    }

    # rotation: Python-created rotation state for the port to resume and finalize
    import rotation as R
    import germline_soma as GS

    rot_dir = out_dir / "rotation"
    if rot_dir.exists():
        shutil.rmtree(rot_dir)
    rot_dir.mkdir(parents=True)
    rot_germline_kp = PC.HybridKeyPair.from_private_seeds(bytes([1]) * 32, bytes([2]) * 32)
    rot_owner_kp = PC.HybridKeyPair.from_private_seeds(bytes([3]) * 32, bytes([4]) * 32)
    rot_quorum_kps = {
        f"q{i}": PC.HybridKeyPair.from_private_seeds(bytes([10 + i]) * 32, bytes([20 + i]) * 32)
        for i in (1, 2, 3)
    }
    rot_germline = GS.create_germline(keypair=rot_germline_kp)
    rot_old_root = bytes([0x33]) * 32
    rot_new_root = bytes([0x44]) * 32
    rot_old = GS.create_soma(root=rot_old_root, era=1)
    rot_habitat = b"rotation-habitat"
    rot_old_split = EC.split_root(rot_old.root, threshold=2, shares=3)
    rot_new_split = EC.split_root(rot_new_root, threshold=2, shares=3)
    rot_policy = R.RevocationPolicy(
        owner_public=rot_owner_kp.public,
        quorum_publics={k: v.public for k, v in rot_quorum_kps.items()},
        quorum_threshold=2,
    )
    rot_plan = R.plan_rotation(rot_old, rot_new_root, rot_germline, reason="rotate", mode="routine")
    rot_state_path = rot_dir / "state.json"
    rot_manager = R.RotationManager(
        rot_plan,
        old_shards=rot_old_split["shards"],
        old_metadata=rot_old_split["metadata"],
        new_shards=rot_new_split["shards"],
        new_metadata=rot_new_split["metadata"],
        germline_public=rot_germline.public,
        revocation_policy=rot_policy,
        state_path=rot_state_path,
    )
    rot_data = {}
    rot_plain = {}
    for index in range(2):
        item_id = f"item-{index}"
        plaintext = f"payload-{index}".encode()
        rot_plain[item_id] = plaintext.hex()
        rot_data[item_id] = {
            "old_blob": BL.seal(
                BL.key_at(rot_old.root, rot_old.era),
                plaintext,
                epoch=rot_old.era,
                habitat=rot_habitat,
            ),
            "habitat": rot_habitat,
        }
    rot_first = rot_manager.reseal_batch(rot_data, batch_size=1)
    rot_state_after_first = json.loads(rot_state_path.read_text(encoding="utf-8"))
    rot_resumed = R.RotationManager(
        rot_plan,
        old_shards=rot_old_split["shards"],
        old_metadata=rot_old_split["metadata"],
        new_shards=rot_new_split["shards"],
        new_metadata=rot_new_split["metadata"],
        germline_public=rot_germline.public,
        revocation_policy=rot_policy,
        state_path=rot_state_path,
    )
    rot_second = rot_resumed.reseal_batch(rot_data, batch_size=1)
    rot_verify = rot_resumed.verify_reseal()
    rot_state_final = json.loads(rot_state_path.read_text(encoding="utf-8"))
    rot_state_final["expected_mac"] = rotation_expected_mac(
        rot_new_split["shards"],
        rot_plan.action_digest,
        rot_state_final["expected_items"],
        rot_state_final["items"],
    )
    rot_state_path.write_text(json.dumps(rot_state_final, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    rot_veto = GS.sign_veto(
        rot_germline,
        action_digest=rot_plan.action_digest,
        era=rot_old.era,
        reason="policy veto",
    )
    rot_rev_plan = R.plan_rotation(rot_old, rot_new_root, rot_germline, reason="rotate", mode="revocation")
    rot_owner_proof = R.sign_owner_authorization(rot_owner_kp, rot_rev_plan, reason="owner approves")
    rot_quorum_proofs = [
        R.sign_quorum_authorization(rot_quorum_kps[signer], rot_rev_plan, signer_id=signer, reason="quorum approves")
        for signer in ("q1", "q2")
    ]
    fixtures["rotation"] = {
        "dir": "rotation",
        "state_file": "rotation/state.json",
        "germline_seeds": [bytes([1]).hex() * 32, bytes([2]).hex() * 32],
        "owner_seeds": [bytes([3]).hex() * 32, bytes([4]).hex() * 32],
        "quorum_seeds": {
            name: [bytes([10 + i]).hex() * 32, bytes([20 + i]).hex() * 32]
            for i, name in ((1, "q1"), (2, "q2"), (3, "q3"))
        },
        "old_root": rot_old_root.hex(),
        "new_root": rot_new_root.hex(),
        "era": 1,
        "generation": 0,
        "habitat": rot_habitat.hex(),
        "old_split": {
            "shards": [s.hex() for s in rot_old_split["shards"]],
            "metadata": rot_old_split["metadata"],
        },
        "new_split": {
            "shards": [s.hex() for s in rot_new_split["shards"]],
            "metadata": rot_new_split["metadata"],
        },
        "plan": {"mode": "routine", "action_digest": rot_plan.action_digest},
        "resumed_plan": {"mode": "revocation", "action_digest": rot_rev_plan.action_digest},
        "first_batch": rot_first,
        "second_batch": rot_second,
        "verified": rot_verify,
        "state_after_first": rot_state_after_first,
        "state_final": rot_state_final,
        "plaintexts": rot_plain,
        "veto": rot_veto,
        "owner_proof": rot_owner_proof,
        "quorum_proofs": rot_quorum_proofs,
    }

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(fixtures, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
