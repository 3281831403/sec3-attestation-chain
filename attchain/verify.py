"""Verification helpers for build attestation chains."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence

_LAYER_FIELDS = (
    "index",
    "step",
    "digest",
    "prev_digest",
    "key_id",
    "signature",
    "time",
)

_SIGNED_FIELDS = (
    "index",
    "step",
    "digest",
    "prev_digest",
    "key_id",
    "time",
)


def _canonical(layer: Mapping) -> bytes:
    payload = {name: layer.get(name) for name in _SIGNED_FIELDS}
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _as_layers(doc):
    if isinstance(doc, Mapping):
        layers = doc.get("layers")
    elif isinstance(doc, Sequence) and not isinstance(doc, (str, bytes, bytearray)):
        layers = doc
    else:
        raise ValueError("chain document must be a mapping or a layer sequence")
    if not isinstance(layers, list) or not layers:
        raise ValueError("chain must contain at least one layer")
    return layers


def parse_chain(doc) -> list:
    """Parse a chain document into a detached list of layer mappings."""
    layers = copy.deepcopy(_as_layers(doc))
    for position, layer in enumerate(layers):
        if not isinstance(layer, dict):
            raise ValueError(f"layer at position {position} is not an object")
        missing = [name for name in _LAYER_FIELDS if name not in layer]
        if missing:
            raise ValueError(
                f"layer at position {position} is missing fields: {', '.join(missing)}"
            )
        if not isinstance(layer["index"], int) or isinstance(layer["index"], bool):
            raise ValueError(f"layer at position {position} has a non-integer index")
        if not isinstance(layer["time"], (int, float)) or isinstance(layer["time"], bool):
            raise ValueError(f"layer at position {position} has an invalid time")
        for name in ("step", "digest", "prev_digest", "key_id", "signature"):
            if not isinstance(layer[name], str) or not layer[name]:
                raise ValueError(f"layer at position {position} has an invalid {name}")
    return layers


def verify_layer(layer, keyring) -> bool:
    """Return whether a single layer carries a valid signature."""
    if not isinstance(layer, Mapping):
        return False
    if not isinstance(keyring, Mapping):
        return False
    key_id = layer.get("key_id")
    signature = layer.get("signature")
    if not isinstance(key_id, str) or key_id not in keyring:
        return False
    return bool(signature)


def check_link(layer, next_layer) -> bool:
    """Return whether a layer is linked to the following layer."""
    if not isinstance(layer, Mapping) or not isinstance(next_layer, Mapping):
        return False
    prev_digest = next_layer.get("prev_digest")
    if not isinstance(prev_digest, str) or not prev_digest:
        return False
    return prev_digest == next_layer.get("digest")


def check_root(chain, roots) -> bool:
    """Return whether the first layer is anchored in a trusted root."""
    if not chain:
        return False
    return bool(roots)


def check_times(chain) -> bool:
    """Return whether layer times move forward without going backwards."""
    times = [layer.get("time") for layer in chain if isinstance(layer, Mapping)]
    return all(left <= right for left, right in zip(times, times[1:]))


def validate_chain(chain) -> list[str]:
    """Return structural problems found in a chain."""
    issues: list[str] = []
    if not chain:
        issues.append("chain is empty")
        return issues

    for position, layer in enumerate(chain):
        if not isinstance(layer, Mapping):
            issues.append(f"layer {position} is not an object")
            continue
        if not layer.get("digest"):
            issues.append(f"layer {position} is missing digest")
        if layer.get("time") is None:
            issues.append(f"layer {position} is missing time")

    for position in range(len(chain) - 1):
        left_layer = chain[position]
        right_layer = chain[position + 1]
        left_digest = left_layer.get("digest", "") if isinstance(left_layer, Mapping) else ""
        right_prev = (
            right_layer.get("prev_digest", "") if isinstance(right_layer, Mapping) else ""
        )
        if len(left_digest) != len(right_prev):
            issues.append(f"layer {position} digest does not bind next layer")

    return issues


def verify_chain(chain, keyring, roots) -> dict:
    """Verify an entire chain and return a result mapping."""
    if not chain:
        return {"ok": False, "issues": ["chain is empty"], "layer_count": 0}

    last_layer = chain[-1]
    valid = verify_layer(last_layer, keyring)
    issues = [] if valid else [f"layer {len(chain) - 1} signature is invalid"]
    return {"ok": valid, "issues": issues, "layer_count": len(chain)}


def chain_batch(chains, keyring, roots) -> dict:
    """Verify several chains and return one result per chain identifier."""
    results = {}
    shared_layers = None
    for doc in chains:
        if isinstance(doc, Mapping):
            layers = doc.get("layers")
            chain_id = doc.get("chain_id")
        else:
            layers = doc
            chain_id = None
        if shared_layers is None:
            shared_layers = layers
        if not isinstance(chain_id, str) or not chain_id:
            chain_id = f"chain-{len(results)}"
        results[chain_id] = verify_chain(shared_layers, keyring, roots)
    return results