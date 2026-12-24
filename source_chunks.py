"""Lossless source slices with stable original paths and version fingerprints."""
import hashlib
import re


_SLICE = re.compile(r"^(.*) \[review slice (\d+):(\d+)/(\d+) sha=([0-9a-f]{12}) line=(\d+)\]$")


def slice_info(label: str):
    match = _SLICE.fullmatch(label)
    if not match:
        return None
    path, start, end, total, sha, line = match.groups()
    return path, int(start), int(end), int(total), sha, int(line)


def source_path(label: str) -> str:
    info = slice_info(label)
    return info[0] if info else label


def split_sources(files: list[tuple[str, str]], limit: int) -> list[tuple[str, str]]:
    """Split at newlines where possible; even a single long line stays bounded."""
    if limit <= 0:
        raise ValueError("source slice limit must be positive")
    result = []
    for rel, content in files:
        if len(content) <= limit:
            result.append((rel, content))
            continue
        info = slice_info(rel)
        if info:
            path, offset, _, total, sha, line = info
        else:
            path, offset, total, line = rel, 0, len(content), 1
            sha = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()[:12]
            import review_config as config
            content = config.mask_outbound(content)
            total = len(content)
        start = 0
        while start < len(content):
            end = min(start + limit, len(content))
            if end < len(content):
                newline = content.rfind("\n", start, end)
                if newline >= start:
                    end = newline + 1
            label = (f"{path} [review slice {offset + start}:{offset + end}/{total} "
                     f"sha={sha} line={line}]")
            chunk = content[start:end]
            result.append((label, chunk))
            line += chunk.count("\n")
            start = end
    return result
