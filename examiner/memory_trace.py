"""Bounded stdlib JSON trace reader and executed-opcode memory accounting."""
import gzip
import json
import re


def trace_events(path):
    decoder = json.JSONDecoder()
    with gzip.open(path, "rt", encoding="utf8") as stream:
        buffer = ""
        while True:
            chunk = stream.read(65536)
            if not chunk:
                raise ValueError("Trace has no structLogs array")
            buffer += chunk
            match = re.search(r'"structLogs"\s*:\s*\[', buffer)
            if match:
                prefix, buffer = buffer[:match.end() - 1], buffer[match.end():]
                break
            if len(buffer) > 1048576:
                raise ValueError("Oversized or unsupported trace header")
        position = 0
        while True:
            while position < len(buffer) and buffer[position] in " \r\n\t,":
                position += 1
            if position < len(buffer) and buffer[position] == "]":
                suffix = buffer[position + 1:] + stream.read(1048577)
                if len(suffix) > 1048576:
                    raise ValueError("Oversized trace suffix")
                document = json.loads(prefix + "[]" + suffix)
                if "error" in document:
                    raise ValueError("RPC trace error")
                result = document["result"]
                del result["structLogs"]
                yield "metadata", result
                return
            try:
                step, end = decoder.raw_decode(buffer, position)
            except json.JSONDecodeError:
                buffer = buffer[position:]
                position = 0
                if len(buffer) > 2097152:
                    raise ValueError("Oversized individual opcode trace record")
                chunk = stream.read(65536)
                if not chunk:
                    raise ValueError("Truncated opcode trace")
                buffer += chunk
                continue
            if not isinstance(step, dict) or "op" not in step or "depth" not in step:
                raise ValueError("Unsupported opcode trace record")
            yield "step", step
            position = end
            if position > 65536:
                buffer = buffer[position:]
                position = 0


def extent(step):
    """Highest touched memory byte from actual bottom-first geth stack operands.

    Zero-length ranges do not expand memory. Profiled transactions must finish
    normally; exceptional-op expansion is deliberately outside this measurement.
    """
    op = step["op"]
    s = [int(value, 16) for value in reversed(step.get("stack", []))]
    def span(offset, size):
        return offset + size if size else 0
    if op in ("MLOAD", "MSTORE"):
        return s[0] + 32
    if op == "MSTORE8":
        return s[0] + 1
    if op in ("KECCAK256", "SHA3", "RETURN", "REVERT") or op.startswith("LOG"):
        return span(s[0], s[1])
    if op in ("CALLDATACOPY", "CODECOPY", "RETURNDATACOPY"):
        return span(s[0], s[2])
    if op == "EXTCODECOPY":
        return span(s[1], s[3])
    if op == "MCOPY":
        return max(span(s[0], s[2]), span(s[1], s[2]))
    if op in ("STATICCALL", "DELEGATECALL"):
        return max(span(s[2], s[3]), span(s[4], s[5]))
    if op in ("CALL", "CALLCODE"):
        return max(span(s[3], s[4]), span(s[5], s[6]))
    if op in ("CREATE", "CREATE2"):
        return span(s[1], s[2])
    return 0


def summarize(path, selected_depth=1):
    frames, counts = {}, {}
    steps = 0
    metadata = None
    for event, item in trace_events(path):
        if event == "metadata":
            metadata = item
            continue
        depth = int(item["depth"])
        frame = frames.setdefault(depth, {"derivedPeakBytes": 0, "snapshotPeakBytes": 0, "snapshotSteps": 0, "steps": 0})
        frame["steps"] += 1
        touched = extent(item)
        frame["derivedPeakBytes"] = max(frame["derivedPeakBytes"], ((touched + 31) // 32) * 32)
        if "memory" in item:
            if not isinstance(item["memory"], list) or any(len(word) != 64 for word in item["memory"]):
                raise ValueError("Unexpected trace memory words")
            frame["snapshotSteps"] += 1
            frame["snapshotPeakBytes"] = max(frame["snapshotPeakBytes"], len(item["memory"]) * 32)
        if depth == selected_depth:
            counts[item["op"]] = counts.get(item["op"], 0) + 1
        steps += 1
    if not metadata or metadata.get("failed") is not False or selected_depth not in frames:
        raise ValueError("Memory profile needs a normally completed selected frame")
    return {"selectedDepth": selected_depth, "peakBytes": frames[selected_depth]["derivedPeakBytes"],
            "framesByDepth": frames, "selectedOpcodeCounts": counts, "totalSteps": steps,
            "traceMetadata": metadata}
