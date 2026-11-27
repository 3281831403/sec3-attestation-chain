"""Invariant tests for build attestation chain verification.

The two security invariants under test:

1. replacing *any* layer of a valid chain fails whole-chain verification;
2. no layer time may go backwards (strictly increasing ordering).
"""

import hashlib
import hmac
import json

import pytest

from attchain.verify import (
    chain_batch,
    check_link,
    check_root,
    check_times,
    parse_chain,
    validate_chain,
    verify_chain,
    verify_layer,
)

KEY_ID = "build-key"
KEY = "build-key-material-2026"
KEYRING = {KEY_ID: KEY}


def _digest(index, step, time, prev_digest):
    raw = f"{index}|{step}|{time}|{prev_digest}".encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _sign(layer, key=KEY):
    payload = {
        name: layer.get(name)
        for name in ("index", "step", "digest", "prev_digest", "key_id", "time")
    }
    blob = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hmac.new(key.encode("utf-8"), blob, hashlib.sha256).hexdigest()


def _make_layers(times=(100, 200, 300), steps=("checkout", "compile", "package")):
    layers = []
    prev_digest = "sha256:genesis"
    for index, (step, timestamp) in enumerate(zip(steps, times)):
        layer = {
            "index": index,
            "step": step,
            "digest": _digest(index, step, timestamp, prev_digest),
            "prev_digest": prev_digest,
            "key_id": KEY_ID,
            "time": timestamp,
        }
        layer["signature"] = _sign(layer)
        layers.append(layer)
        prev_digest = layer["digest"]
    return layers


def _doc(layers, chain_id="cid"):
    return {"chain_id": chain_id, "layers": layers}


def _roots(layers):
    return [layers[0]["digest"]]


def test_happy_path_passes_every_check():
    layers = _make_layers()
    assert verify_chain(_doc(layers, "ok"), KEYRING, _roots(layers))["ok"] is True
    assert validate_chain(layers) == []
    assert check_times(layers) is True


def test_every_layer_signature_is_actually_verified():
    # Tampering with the signature of *any* layer, not only the last one,
    # must fail verification.
    for tampered in range(3):
        layers = _make_layers()
        layers[tampered]["signature"] = "0" * 64
        result = verify_chain(_doc(layers, f"sig-{tampered}"), KEYRING, _roots(layers))
        assert result["ok"] is False
        assert any("signature is invalid" in issue for issue in result["issues"])
        assert verify_layer(layers[tampered], KEYRING) is False


def test_replacing_any_layer_breaks_the_chain():
    # Realistic replacement attack: splice a fully valid layer from a
    # different chain into this one, keeping its original signature.
    # The attacker holds no key, so every signed field and signature
    # stay as they were on the donor chain. This must fail at every
    # position -- via a broken digest link or a lost root anchor.
    donor = _make_layers(
        times=(50, 150, 250), steps=("checkout", "compile", "publish")
    )
    for replaced in range(3):
        original = _make_layers()
        layers = _make_layers()
        layers[replaced] = dict(donor[replaced])
        result = verify_chain(
            _doc(layers, f"rogue-{replaced}"), KEYRING, _roots(original)
        )
        assert result["ok"] is False
        assert any(
            "does not bind" in issue or "trusted root" in issue or "signature" in issue
            for issue in result["issues"]
        )

    # The head replacement specifically loses the trusted-root anchor.
    original = _make_layers()
    layers = _make_layers()
    layers[0] = dict(donor[0])
    result = verify_chain(_doc(layers, "rogue-head"), KEYRING, _roots(original))
    assert result["ok"] is False
    assert any("trusted root" in issue for issue in result["issues"])


def test_modifying_a_signed_field_invalidates_signature():
    for field in ("step", "time", "digest", "prev_digest"):
        layers = _make_layers()
        middle = layers[1]
        if field == "time":
            middle[field] = middle[field] + 1
        elif field == "step":
            middle[field] = "tampered"
        else:
            middle[field] = "sha256:" + "f" * 64
        assert verify_layer(middle, KEYRING) is False
        result = verify_chain(_doc(layers, field), KEYRING, _roots(_make_layers()))
        assert result["ok"] is False


def test_unknown_or_wrong_key_is_rejected():
    layers = _make_layers()
    assert verify_layer(layers[0], {}) is False
    assert verify_layer(layers[0], {"other-key": KEY}) is False
    # A signature produced with another key material must not validate.
    layers[0]["signature"] = _sign(layers[0], key="attacker-secret")
    assert verify_layer(layers[0], KEYRING) is False


def test_each_layer_must_bind_the_next_digest():
    layers = _make_layers()
    for position in range(len(layers) - 1):
        assert check_link(layers[position], layers[position + 1]) is True

    broken = _make_layers()
    broken[2]["prev_digest"] = "sha256:" + "9" * 64
    assert check_link(broken[1], broken[2]) is False
    result = verify_chain(_doc(broken, "unbound"), KEYRING, _roots(layers))
    assert result["ok"] is False
    assert any("does not bind" in issue for issue in result["issues"])


def test_root_anchor_must_match_first_layer_digest():
    layers = _make_layers()
    assert check_root(layers, _roots(layers)) is True
    assert check_root(layers, ["sha256:" + "0" * 64]) is False
    assert check_root(layers, []) is False
    assert check_root([], _roots(layers)) is False

    result = verify_chain(_doc(layers, "no-root"), KEYRING, ["sha256:" + "0" * 64])
    assert result["ok"] is False
    assert any("trusted root" in issue for issue in result["issues"])


def test_missing_middle_layer_rejected_end_to_end():
    layers = _make_layers()
    gap = [layers[0], layers[2]]  # index 1 removed, remaining indices unchanged
    with pytest.raises(ValueError):
        parse_chain(_doc(gap, "gap"))
    result = verify_chain(_doc(gap, "gap"), KEYRING, _roots(layers))
    assert result["ok"] is False


def test_times_must_be_strictly_increasing():
    assert check_times(_make_layers(times=(1, 2, 3))) is True
    assert check_times(_make_layers(times=(1, 1, 2))) is False  # equal => rejected
    assert check_times(_make_layers(times=(3, 2, 1))) is False  # backwards => rejected
    assert check_times([{"time": 1}]) is True
    assert check_times([]) is False

    equal = _make_layers(times=(100, 200, 200))
    result = verify_chain(_doc(equal, "equal-time"), KEYRING, _roots(equal))
    assert result["ok"] is False
    assert any("strictly increasing" in issue for issue in result["issues"])


def test_malformed_documents_never_pass():
    assert verify_chain([], KEYRING, ["sha256:" + "0" * 64])["ok"] is False
    assert verify_chain({"layers": []}, KEYRING, [])["ok"] is False
    assert verify_chain("not-a-chain", KEYRING, [])["ok"] is False
    result = verify_chain(
        _doc([{"index": 0}], "bad-layer"), KEYRING, []
    )
    assert result["ok"] is False


def test_batch_proofs_are_independent():
    good = _make_layers()
    bad_sig = _make_layers()
    bad_sig[0]["signature"] = "0" * 64
    bad_time = _make_layers(times=(300, 200, 100))

    results = chain_batch(
        [
            _doc(good, "good"),
            _doc(bad_sig, "bad-sig"),
            _doc(bad_time, "bad-time"),
            "garbage",
        ],
        KEYRING,
        _roots(good),
    )

    assert set(results) == {"good", "bad-sig", "bad-time", "chain-3"}
    assert results["good"]["ok"] is True
    assert results["bad-sig"]["ok"] is False
    assert results["bad-time"]["ok"] is False
    assert results["chain-3"]["ok"] is False
    # The good proof must be unaffected by the bad entries around it.
    assert results["good"]["layer_count"] == 3


def test_batch_does_not_share_layers_between_documents():
    first = _make_layers()
    second = _make_layers()
    second[-1]["signature"] = "0" * 64
    results = chain_batch(
        [_doc(first, "first"), _doc(second, "second")],
        KEYRING,
        _roots(first),
    )
    assert results["first"]["ok"] is True
    assert results["second"]["ok"] is False
