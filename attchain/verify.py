"""Verification helpers for build attestation chains.

A valid chain must satisfy all of the following:

* every layer carries a valid HMAC signature over its signed fields,
  verified with the key named by the layer's ``key_id``;
* every layer is bound to the next one: ``next.prev_digest == layer.digest``;
* the first layer's digest is anchored in the set of trusted roots;
* layer indices are consecutive starting at zero, so removing any
  intermediate layer is rejected while parsing;
* layer times are strictly increasing.

Replacing any layer therefore breaks either its signature, the digest
link to its neighbour, or the root anchor, and fails the whole chain.
"""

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
    """Parse a chain document into a detached list of layer mappings.

    Raises ``ValueError`` for malformed layers, bad field types, or a
    non-consecutive index sequence (a missing intermediate layer).
    """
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
        if layer["index"] != position:
            raise ValueError(
                f"layer at position {position} has index {layer['index']}; "
                "indices must be consecutive starting at 0"
            )
        if not isinstance(layer["time"], (int, float)) or isinstance(layer["time"], bool):
            raise ValueError(f"layer at position {position} has an invalid time")
        for name in ("step", "digest", "prev_digest", "key_id", "signature"):
            if not isinstance(layer[name], str) or not layer[name]:
                raise ValueError(f"layer at position {position} has an invalid {name}")
    return layers


def verify_layer(layer, keyring) -> bool:
    """Return whether a single layer carries a valid HMAC signature."""
    if not isinstance(layer, Mapping) or not isinstance(keyring, Mapping):
        return False
    key_id = layer.get("key_id")
    signature = layer.get("signature")
    if not isinstance(key_id, str) or not isinstance(signature, str) or not signature:
        return False
    key = keyring.get(key_id)
    if not isinstance(key, str) or not key:
        return False
    expected = hmac.new(
        key.encode("utf-8"),
        _canonical(layer),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def check_link(layer, next_layer) -> bool:
    """Return whether ``layer`` is bound to ``next_layer``.

    The binding holds when the next layer's ``prev_digest`` equals the
    current layer's ``digest``.
    """
    if not isinstance(layer, Mapping) or not isinstance(next_layer, Mapping):
        return False
    digest = layer.get("digest")
    prev_digest = next_layer.get("prev_digest")
    if not isinstance(digest, str) or not digest:
        return False
    if not isinstance(prev_digest, str) or not prev_digest:
        return False
    return hmac.compare_digest(digest, prev_digest)


def check_root(chain, roots) -> bool:
    """Return whether the first layer's digest is a trusted root."""
    if not chain or not isinstance(chain[0], Mapping):
        return False
    # A string/bytes is a container of characters, not a set of roots.
    if isinstance(roots, (str, bytes, bytearray)) or not isinstance(roots, Sequence):
        return False
    head_digest = chain[0].get("digest")
    if not isinstance(head_digest, str) or not head_digest:
        return False
    return any(
        isinstance(root, str) and hmac.compare_digest(root, head_digest)
        for root in roots
    )


def check_times(chain) -> bool:
    """Return whether layer times are strictly increasing."""
    times: list = []
    for layer in chain:
        if not isinstance(layer, Mapping):
            return False
        value = layer.get("time")
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return False
        times.append(value)
    if not times:
        return False
    return all(left < right for left, right in zip(times, times[1:]))


def validate_chain(chain) -> list[str]:
    """Return structural problems found in a chain."""
    issues: list[str] = []
    if not chain:
        issues.append("chain is empty")
        return issues

    object_layers = [layer for layer in chain if isinstance(layer, Mapping)]

    for position, layer in enumerate(chain):
        if not isinstance(layer, Mapping):
            issues.append(f"layer {position} is not an object")
            continue
        if not layer.get("digest"):
            issues.append(f"layer {position} is missing digest")
        if layer.get("time") is None:
            issues.append(f"layer {position} is missing time")
        index = layer.get("index")
        if not isinstance(index, int) or isinstance(index, bool) or index != position:
            issues.append(f"layer {position} has a non-consecutive index")

    for position in range(len(chain) - 1):
        left_layer = chain[position]
        right_layer = chain[position + 1]
        left_digest = (
            left_layer.get("digest", "") if isinstance(left_layer, Mapping) else ""
        )
        right_prev = (
            right_layer.get("prev_digest", "")
            if isinstance(right_layer, Mapping)
            else ""
        )
        if left_digest != right_prev:
            issues.append(f"layer {position} digest does not bind next layer")

    if object_layers and not check_times(object_layers):
        issues.append("layer times are not strictly increasing")

    return issues


def verify_chain(chain, keyring, roots) -> dict:
    """Verify an entire chain and return a result mapping.

    Every layer signature, every digest link, the trusted-root anchor
    and the strict time ordering are checked. Malformed documents yield
    ``ok: False`` with an explanatory issue instead of raising.
    """
    try:
        layers = parse_chain(chain)
    except (TypeError, ValueError) as exc:
        return {"ok": False, "issues": [str(exc)], "layer_count": 0}

    issues: list[str] = []

    for position, layer in enumerate(layers):
        if not verify_layer(layer, keyring):
            issues.append(f"layer {position} signature is invalid")

    for position in range(len(layers) - 1):
        if not check_link(layers[position], layers[position + 1]):
            issues.append(
                f"layer {position} digest does not bind layer {position + 1}"
            )

    if not check_root(layers, roots):
        issues.append("chain head is not anchored in a trusted root")

    if not check_times(layers):
        issues.append("layer times are not strictly increasing")

    return {"ok": not issues, "issues": issues, "layer_count": len(layers)}


def chain_batch(chains, keyring, roots) -> dict:
    """Verify several chains, keeping each proof fully independent.

    Every document is parsed and verified on its own; one malformed or
    invalid chain can never affect the result of another entry.
    """
    results: dict = {}
    if not isinstance(chains, Sequence) or isinstance(chains, (str, bytes, bytearray)):
        return results

    for doc in chains:
        if isinstance(doc, Mapping):
            chain_id = doc.get("chain_id")
        else:
            chain_id = None
        if not isinstance(chain_id, str) or not chain_id:
            chain_id = f"chain-{len(results)}"
        try:
            results[chain_id] = verify_chain(doc, keyring, roots)
        except Exception as exc:  # defensive: isolate one bad proof
            results[chain_id] = {
                "ok": False,
                "issues": [f"verification failed: {exc}"],
                "layer_count": 0,
            }
    return results
