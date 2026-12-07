"""Local Shell control-frame demultiplexing for source-bound diagnostic captures.

This preserves raw captures and accepts no general terminal authentication claim.
Callers supply their existing complete row grammars, retain all semantic gates,
and strengthen the group-only binding when a real producer PID is available.
"""
from bisect import bisect_right
import re


def demultiplex_foreground(stdout, strict_row_patterns):
    """Return a derived view and explicit traces; never mutate the raw input.

    Patterns are (label, full-row-regex) pairs. A complete canonical foreground
    frame must interrupt a row, and removing it must reconstruct that exact
    grammar. Each original ``^shell>\n`` window admits at most one frame.
    A complete foreground line outside an interrupted evidence row is retained.
    """
    if not isinstance(stdout, str):
        raise ValueError('transport stdout must be text')
    patterns = [(label, re.compile(pattern)) for label, pattern in strict_row_patterns]
    if any(not isinstance(label, str) or not label for label, _ in patterns):
        raise ValueError('transport row label is invalid')
    prompts = [match.end() for match in re.finditer(r'^shell>\n', stdout, re.M)]
    frames = list(re.finditer(r'foreground=([1-9][0-9]{0,19})\n', stdout))
    frame_counts = {}
    for frame in frames:
        window = bisect_right(prompts, frame.start())
        frame_counts[window] = frame_counts.get(window, 0) + 1
    candidates = []
    for frame in frames:
        start = stdout.rfind('\n', 0, frame.start()) + 1
        if start == frame.start():
            continue
        end = stdout.find('\n', frame.end())
        if end < 0:
            end = len(stdout)
        row = stdout[start:frame.start()] + stdout[frame.end():end]
        labels = [label for label, pattern in patterns if pattern.fullmatch(row)]
        if not labels:
            continue
        if len(labels) != 1:
            raise ValueError('transport reconstructed row grammar is ambiguous')
        pid = int(frame.group(1))
        if pid >= 2**64:
            raise ValueError('transport foreground PID is out of bounds')
        candidates.append((frame, dict(
            byte_offset=len(stdout[:frame.start()].encode('utf-8')),
            byte_length=len(frame.group().encode('utf-8')), pid=pid,
            window=bisect_right(prompts, frame.start()), label=labels[0],
            original_frame=frame.group(), reconstructed_row=row, row=row,
            binding='shell-command-group-only')))
    if any(count != 1 for count in frame_counts.values()):
        raise ValueError('transport foreground interleaving must be unique per Shell window')
    normalized, cursor = [], 0
    for frame, _ in candidates:
        normalized.append(stdout[cursor:frame.start()])
        cursor = frame.end()
    normalized.append(stdout[cursor:])
    return ''.join(normalized), [trace for _, trace in candidates]
