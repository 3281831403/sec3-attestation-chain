import hashlib
import hmac
import json

import pytest

from attchain.verify import (
    chain_batch,
    check_link,
    check_root,
    parse_chain,
    verify_layer,
)

KEY_ID = "build-key"
KEY = "build-key-material-2026"
KEYRING = {KEY_ID: KEY}


def _digest(index, step, time, prev_digest):
    raw = f"{index}|{step}|{time}|{prev_digest}".encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _sign(layer):
    payload = {
        name: layer.get(name)
        for name in ("index", "step", "digest", "prev_digest", "key_id", "time")
    }
    blob = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hmac.new(KEY.encode("utf-8"), blob, hashlib.sha256).hexdigest()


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


def _doc(layers, chain_id):
    return {"chain_id": chain_id, "layers": layers}


def test_parse_chain_rejects_missing_middle_layer():
    layers = _make_layers()
    gap = [layers[0], layers[2]]
    with pytest.raises(ValueError):
        parse_chain(_doc(gap, "gap-chain"))


def test_verify_layer_rejects_bad_signature():
    layers = _make_layers()
    layers[1]["signature"] = "0" * 64
    assert verify_layer(layers[1], KEYRING) is False


def test_check_link_rejects_unbound_next_layer():
    layer = {
        "digest": "sha256:" + "a" * 64,
        "prev_digest": "sha256:genesis",
    }
    next_layer = {
        "digest": "sha256:" + "b" * 64,
        "prev_digest": "sha256:" + "b" * 64,
    }
    assert check_link(layer, next_layer) is False


def test_check_root_rejects_untrusted_chain_head():
    layers = _make_layers()
    assert check_root(layers, ["sha256:" + "0" * 64]) is False


def test_chain_batch_keeps_two_proofs_independent():
    first = _make_layers()
    second = _make_layers()
    second[-1]["signature"] = "0" * 64

    results = chain_batch(
        [_doc(first, "first"), _doc(second, "second")],
        KEYRING,
        [first[0]["digest"]],
    )

    assert results["first"]["ok"] is True
    assert results["second"]["ok"] is False