"""Common review utilities for findings, file updates and source partitioning."""
import contextlib
import functools
import hashlib
import itertools
import json
import os
import re
import sys
import time
import tempfile
from datetime import datetime
from pathlib import Path

# Счётчик для уникальных имён временных файлов atomic_write_text.
_TMP_SEQ = itertools.count()
# Ретрай os.replace на PermissionError (Windows: цель держит другой процесс).
_REPLACE_ATTEMPTS = 5
_REPLACE_PAUSE_S = 0.3

from review_runtime import StatePaths, current
from review_inputs import strict_json
from review_config import (LOCK_ENV, REGISTRY, STATE_DIR, _state_rmw_lock,
                           findings_header, ideas_header)

FINDINGS_LOCK = STATE_DIR / "state" / ".findings.lock"


def runtime_paths(runtime):
    return dict(REGISTRY=runtime.registry, FINDINGS_LOCK=runtime.home / "state/.findings.lock")


state_paths = StatePaths(globals(), runtime_paths)


class FindingsLockTimeout(TimeoutError):
    """A findings update must be retried without acknowledging its input."""


def validate_journal_root(root):
    if (root.is_symlink() or getattr(root, "is_junction", lambda: False)()
            or root.absolute() != root.resolve()):
        raise ValueError("Refusing to write through a linked project directory")


def _under_findings_lock(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        target = Path(args[0] if args else kwargs.get("project_dir", kwargs.get("path")))
        root = target if target.is_dir() else target.parent
        validate_journal_root(root)
        for name in ("FINDINGS.md", "FINDINGS-archive.md", "IDEAS.md", "IDEAS-archive.md"):
            if (root / name).is_symlink():
                raise ValueError(f"refusing to update linked {name}")
        lock = Path(os.environ.get(LOCK_ENV) or state_paths.FINDINGS_LOCK)
        # _state_rmw_lock берёт `<path>.lock` — отдаём ему путь без суффикса.
        with contextlib.ExitStack() as stack:
            try:
                shared = Path(tempfile.gettempdir()) / "code-review-locks"
                if os.name != "nt":
                    shared = shared.with_name(f"code-review-locks-{os.getuid()}")
                    shared.mkdir(mode=0o700, exist_ok=True)
                    info = shared.lstat()
                    if info.st_uid != os.getuid() or info.st_mode & 0o077:
                        raise ValueError("Unsafe temporary lock directory")
                if shared.is_symlink() or getattr(shared, "is_junction", lambda: False)():
                    raise ValueError("Unsafe temporary lock directory")
                stack.enter_context(_state_rmw_lock(shared / project_root_hash(root), wait=10.0))
                stack.enter_context(_state_rmw_lock(lock.with_suffix(""), wait=10.0))
                validate_journal_root(root)
            except TimeoutError as exc:
                raise FindingsLockTimeout(str(exc)) from exc
            return fn(*args, **kwargs)
    return wrapper

# Use smaller chunks when the input crosses the partition threshold.
# дольше прогон. Бюджет это выдерживает (полный проход ≈9 п.п. месячного окна).
PARTITION_THRESHOLD = 240_000
MAX_CHARS_PER_PART = 200_000

# Канонический «kind»-бакет для cross-tool дедупа. code-review шлёт
# category='bug', project-analysis — dimension='logic' на ту же проблему;
# без нормализации хэши расходятся и FINDINGS.md получает дубль.
_KIND_BUCKET = {
    "bug": "correctness",
    "logic": "correctness",
    "correctness": "correctness",
    "optimization": "optimization",
    "opt": "optimization",
    "performance": "optimization",
}

# Объединённый набор паттернов: бывшие redact_secrets (code-review-cron.py /
# code-review-multi.py), _SECRET_PATTERNS/_mask_secrets (code-review-cron.py)
# и _SECRET_PATTERNS (panalysis/routing.py). Порядок: специфичные → generic.
_SECRET_PATTERNS = [
    (re.compile(r"\b(?:gh[pousr]_|github_pat_|glpat-)[\w-]{15,}"), "[REDACTED-TOKEN]"),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]+\.[\w-]+"), "[REDACTED-TOKEN]"),
    (re.compile(r"(?i)\bBearer\s+[\w./+=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(\bauthorization[ \t]*:[ \t]*Basic)[ \t]+[A-Za-z0-9+/=_-]+"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(\b[\w+.-]+://[^/\s:@]*:)[^/\s]+@"), r"\1[REDACTED]@"),
    (re.compile(r"-----BEGIN[^-\n]*PRIVATE KEY(?: BLOCK)?-----.*?-----END[^-\n]*PRIVATE KEY(?: BLOCK)?-----", re.S),
     lambda m: "[REDACTED-PRIVATE-KEY]" + "\n" * m[0].count("\n")),
    (re.compile(r"<(password|secret|token|key)\b[^>]*>.*?</\1\s*>", re.I | re.S),
     lambda m: f"<{m[1]}>[REDACTED]</{m[1]}>" + "\n" * m[0].count("\n")),
    (re.compile(r"\d{8,10}:[A-Za-z0-9_-]{35}"), "[REDACTED-TOKEN]"),       # telegram bot token
    (re.compile(r"GOCSPX-[A-Za-z0-9_\-]{20,}"), "GOCSPX-***REDACTED***"),  # google client secret
    (re.compile(r"1//[A-Za-z0-9_\-]{20,}"), "1//***REDACTED***"),          # google refresh token
    (re.compile(r"sk-[A-Za-z0-9_\-]{20,}"), "sk-***REDACTED***"),
    (re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}"), "AKIA***REDACTED***"),
    (re.compile(r"(?:xox[pbaros]|xapp)-[\w-]{10,}"), "xoxb-***REDACTED***"),
    (re.compile(r"\b[A-Za-z0-9+/]{43}="), "[REDACTED-KEY]"),               # bare base64 (32-byte key)
    # generic key/token/password/secret = value (имя ключа сохраняем).
    # Кавычка ПЕРЕД разделителем не менее важна, чем после: значение цитируют
    # обоими способами — `TOKEN=value` в дампе окружения и `{'TOKEN': 'value'}`
    # в питоновском репре, который печатает любой упавший assert. Без неё
    # закрывающая кавычка после имени рвала совпадение, и хвосты красных наборов
    # уезжали в лог, FINDINGS.md и Telegram с живым значением.
]

_FIELD = (r"(?:(?:[\w-]*[_-]|api|access|auth|private|session|refresh|client|db|account|"
          r"[\w-]+(?=(?-i:[A-Z])))?(?:key|token|secret|password|passwd|pwd|credentials?|"
          r"auth|authorization|cookie)(?:[_-][\w-]+)?)")
_SENSITIVE = re.compile(_FIELD, re.I)
_ASSIGNMENT = re.compile(
    r"(?i)(\b" + _FIELD + r"""(?:\\?['"])?\s*[:=]\s*)"""
    r"""(?:([rbfu]{0,2})(["]{3}|[']{3}|\\["']|["'])([\s\S]*?)(?<!\\)\3"""
    r"""|([^\s"',;{}]+))""")


def _redact(match):
    if match[3]:
        quote = match[3]
        return (match[1] + match[2] + quote + "[REDACTED]" + "\n" * match[4].count("\n") + quote)
    value = match[5]
    if value.startswith("[REDACTED") or re.match(r"^(?:os\.environ(?:\.get)?|os\.getenv|getenv)[(\[]", value):
        return match[0]
    if value in ("Basic", "Bearer") and match.string[match.end():].lstrip().startswith("[REDACTED"):
        return match[0]
    return match[1] + "[REDACTED]"


def redaction_rules(home):
    path = home / "redact-patterns.txt"
    if path.is_symlink() or path.resolve().parent != home.resolve():
        raise ValueError("Invalid redaction file path")
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        return ()
    rules = []
    for i, line in enumerate(lines, 1):
        if not line.strip() or line.startswith("#"):
            continue
        try:
            expr = line[6:] if line.startswith("regex:") else re.escape(line.removeprefix("literal:"))
            pattern = re.compile(expr)
            if pattern.search(""):
                raise ValueError
        except (ValueError, re.error, OverflowError) as exc:
            raise ValueError(f"Invalid redaction rule at line {i}") from exc
        rules.append((pattern, "[REDACTED]"))
    return tuple(rules)


def safe_response(content):
    """Only store a raw reply when the nested values can be redacted structurally."""
    if not isinstance(content, str):
        return None
    try:
        fence = re.fullmatch(r"\s*```(?:json)?\s*\n(.*?)\n```\s*", content, re.S)
        data = strict_json(fence[1] if fence else content)
    except ValueError:
        return None
    return json.dumps(mask_structure(data), ensure_ascii=False)


def mask_secrets(text: str) -> str:
    """Маскировать credential-looking строки перед записью в логи/FINDINGS.md.

    Review-выводы модели часто цитируют те самые секреты, которые флагируют
    (bot-токены, приватные ключи, hardcoded-пароли). Логи и FINDINGS.md
    остаются на диске / уходят в git — живые значения там недопустимы.
    """
    if not text:
        return text
    return redact(text)[0]


def redact(text):
    """Report changed spans without retaining any matched values."""
    count = 0
    for pattern, replacement in (*_SECRET_PATTERNS, (_ASSIGNMENT, _redact),
                                 *getattr(current(), "redaction_rules", ())):
        def replace(m):
            nonlocal count
            masked = replacement(m) if callable(replacement) else m.expand(replacement)
            count += int(masked != m[0])
            return masked
        text = pattern.sub(replace, text)
    return text, count


def mask_structure(obj):
    """Mask decoded values before serialization, including sensitive field names."""
    if isinstance(obj, str):
        return mask_secrets(obj.encode("utf-8", "replace").decode("utf-8"))
    if isinstance(obj, dict):
        return {k: ("[REDACTED]" if isinstance(k, str) and _SENSITIVE.fullmatch(k)
                    else safe_response(v) if k == "raw_content" else mask_structure(v))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [mask_structure(v) for v in obj]
    return obj


def finding_hash(f: dict) -> str:
    """Hash находки БЕЗ `lines`; нормализуем только line-number-подобные цифры
    в description — модели смещают номера строк (GLM — до 4000, замер на 5.2), и те же
    цифры просачиваются в текст описания.

    Третье поле payload — канонический kind: category (code-review) или
    dimension (panalysis) сводятся через `_KIND_BUCKET` к одному бакету
    (bug/logic→correctness, optimization/opt/performance→optimization), чтобы
    та же проблема от разных инструментов давала ОДИН хэш (cross-tool дедуп).
    ВНИМАНИЕ: смена формулы инвалидирует старые хэши в seen-файлах
    (TTL 30 дней сам их почистит).
    """
    # 160, а не 80: у русских описаний общее начало длинное («в функции X при
    # обработке…»), и срез в 80 символов выкидывал ровно различающий хвост —
    # вторая находка молча терялась навсегда (seen + existing_finding_hashes).
    desc = re.sub(r"\s+", " ", (f.get("description", "") or "").lower()).strip()
    # Нормализуем ТОЛЬКО line-number-подобные токены (file.py:253, "line 253",
    # "строка 253", "L253") — их модели смещают. Значимые числа (пороги/
    # таймауты/размеры) сохраняем: глобальный re.sub(r"\d+","#") схлопывал
    # разные находки в один dedup-ключ ("порог 250000" ≡ "300000").
    # Двоеточие обрабатывается только после пути/идентификатора (utils.py:253),
    # иначе под нормализацию попадало любое «timeout: 600» — и «600» с «300»
    # давали один хэш вопреки соседнему комментарию.
    desc = re.sub(r"(?i)([\w./\\-]+\.\w+:)\d+", r"\1#", desc)
    desc = re.sub(r"(?i)(\bline\s+|\bстро[а-я]*\s+|\bl)\d+", r"\1#", desc)
    raw_kind = (f.get("category") or f.get("dimension") or "").lower()
    if raw_kind != "feature":
        desc = desc[:160]
    kind = _KIND_BUCKET.get(raw_kind, raw_kind)
    payload = f"{f.get('file', '')}|{kind}|{desc}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def greedy_partition(files: list, max_chars: int) -> list[list]:
    """Greedy bin-packing: большие файлы first, в наиболее заполненную подходящую часть, чтобы сократить число запросов.
    Крупные файлы сначала делятся на фрагменты с сохранением пути и версии.
    Ни один bin не превышает max_chars.

    files — list of (rel_path, content).
    """
    if not files:
        return []
    from source_chunks import source_path, split_sources

    def overhead(path, sliced):
        framing = len(path) + 52 + (120 if sliced else 0)
        # A tiny explicit source cap can be shorter than a single heading.
        return framing if framing < max_chars // 2 else 0

    pieces = []
    for path, body in files:
        sliced = len(body) + overhead(path, False) > max_chars
        pieces.extend(split_sources([(path, body)], max_chars - overhead(path, sliced)))
    sorted_files = sorted(pieces, key=lambda f: len(f[1]), reverse=True)
    bins: list[list] = []  # каждый bin: list of (rel, content)
    bin_sizes: list[int] = []
    for f in sorted_files:
        path = source_path(f[0])
        sz = len(f[1]) + overhead(path, path != f[0])
        # Найти bin куда влезает; иначе — новый
        target = -1
        best_size = -1
        for i, bs in enumerate(bin_sizes):
            if bs + sz <= max_chars and bs > best_size:
                target = i
                best_size = bs
        if target == -1:
            bins.append([f])
            bin_sizes.append(sz)
        else:
            bins[target].append(f)
            bin_sizes[target] += sz
    return bins


def project_root_hash(path: Path) -> str:
    """Disambiguate identically named projects without logging absolute paths."""
    return hashlib.sha256(os.path.normcase(str(path.resolve())).encode("utf-8")).hexdigest()


def registry_path(path_s: str) -> Path:
    """Resolve relative paths next to the registry, independent of the caller's cwd."""
    path = Path(path_s.replace("\\", "/"))
    return (path if path.is_absolute() else state_paths.REGISTRY.parent / path).resolve()


def atomic_write_text(path: Path, text: str) -> None:
    """Atomic запись: tmp в той же директории + os.replace. Падение посреди
    записи не обрезает и не теряет существующий FINDINGS.md/IDEAS.md.

    Имя tmp уникально (pid + счётчик): при фиксированном `.tmp` два писателя,
    пересёкшихся во времени, писали в ОДИН файл, и один затирал наполовину
    записанное другим ещё до replace — в цель уезжала смесь двух версий.
    """
    if path.is_symlink():
        raise ValueError(f"refusing to replace linked {path.name}")
    if path.name in {"FINDINGS.md", "FINDINGS-archive.md", "IDEAS.md"} and path.exists():
        with path.open("rb") as stream:
            if stream.readline().endswith(b"\r\n"):
                text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    tmp = path.with_name(f"{path.name}.{os.getpid()}-{next(_TMP_SEQ)}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8", newline="\n")
        # На Windows os.replace отказывает PermissionError [WinError 5], пока цель
        # открыта другим процессом без FILE_SHARE_DELETE (антивирус, индексатор,
        # редактор). Это секунды — короткий ретрай, потом наверх.
        for attempt in range(_REPLACE_ATTEMPTS):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if attempt == _REPLACE_ATTEMPTS - 1:
                    raise
                time.sleep(_REPLACE_PAUSE_S)
    except BaseException:
        # Иначе брошенный tmp остаётся лежать рядом с целью после каждого сбоя.
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def read_for_rewrite(path: Path) -> str | None:
    """Текст файла, который вызывающий перепишет ЦЕЛИКОМ, либо None — не трогать.

    Строго UTF-8. errors="replace" годится для чтения, но не для перезаписи:
    чужие байты (cp1251 после Get-Content/Set-Content в PS 5.1 без -Encoding)
    становятся U+FFFD, файл пишется обратно, и русский текст открытых записей
    пропадает необратимо — при этом портится файл в репозитории. Фолбэка на
    cp1251 нет намеренно: у смешанного файла он превратил бы в кракозябры уже
    UTF-8-часть. Причина отказа уходит в stderr.
    """
    try:
        with path.open(encoding="utf-8", newline="") as stream:
            return stream.read()
    except UnicodeDecodeError as e:
        print(f"[crutils] {path}: не UTF-8 ({e.reason}, байт {e.start}) — файл НЕ переписан",
              file=sys.stderr)
        return None


# Заголовок записи FINDINGS.md: `## 2026-09-10 · Текст [P2]`. Дата и приоритет
# отбрасываются — сторож пишет их сам и мог завести находку в другой день.
_FINDING_TITLE_RE = re.compile(r"^##\s+\d{4}-\d{2}-\d{2}\s+·\s+(.+?)(?:\s+\[[^\]]*\])?\s*$")


@_under_findings_lock
def remove_findings(path: Path, titles) -> list[str]:
    """Remove entries by their exact titles and return the titles actually removed."""
    if not path.is_file():
        return []
    text = read_for_rewrite(path)
    if text is None:
        return []
    wanted = set(titles)
    # Шапка — всё до первой записи, дальше по одной записи целиком (тело уезжает
    # вместе с заголовком). Режем только по `## ` ВНЕ code-fence: наивный split
    # по `^## ` отрезал кусок записи, у которой в ```-блоке строка начинается с `## `.
    head, entries = split_findings_blocks(text)
    kept, removed = [], []
    for entry in entries:
        m = _FINDING_TITLE_RE.match(entry.splitlines()[0])
        (removed if m and m.group(1).strip() in wanted else kept).append(entry)
    if not removed:
        return []
    body = "".join(kept)
    atomic_write_text(path, head + body)
    return [_FINDING_TITLE_RE.match(e.splitlines()[0]).group(1).strip() for e in removed]


def open_finding_titles(text: str) -> set[str]:
    """Заголовки ОТКРЫТЫХ записей FINDINGS.md — без даты и приоритета.

    Запись — только строка `## дата · …` вне code-fence. Поиск подстроки по
    всему файлу глушил находку чужой цитатой её заголовка (Evidence code-review),
    а `## …` внутри ```-блока за запись принимал. Запись с закрытым статусом
    (done, wontfix, …) открытой не считается: её снимет cleanup, а повод уже новый.
    """
    titles: set[str] = set()
    for block in split_findings_blocks(text)[1]:
        m = _FINDING_TITLE_RE.match(block.split("\n", 1)[0])
        if m and _closed_disposition(block) is None:
            titles.add(m.group(1).strip())
    return titles


def _insert_addendum(text: str, title: str, addendum: str) -> str:
    """Дописать `addendum` в открытую запись `title` — перед её строкой статуса."""
    offsets = _section_offsets(text) + [len(text)]
    for a, b in zip(offsets, offsets[1:]):
        block = text[a:b]
        m = _FINDING_TITLE_RE.match(block.split("\n", 1)[0])
        if not m or m.group(1).strip() != title or _closed_disposition(block) is not None:
            continue
        status = list(_STATUS_LINE_RE.finditer(block))
        if status:
            pos = a + status[-1].start()
            return text[:pos] + addendum.rstrip("\n") + "\n" + text[pos:]
        pos = a + len(block.rstrip("\n"))
        return text[:pos] + "\n" + addendum.rstrip("\n") + text[pos:]
    return text


@_under_findings_lock
def upsert_finding(path: Path, project: str, title: str, priority: str,
                   context: str, what: str, proposal: str, *,
                   addendum: str | None = None, today: str | None = None) -> str:
    """Завести в FINDINGS.md ОДНУ запись `title` — единственная вставка для кода.

    Возвращает, что сделано:
      "created"  — запись легла сверху, перед первой записью (с учётом code-fence
                   и маркеров авто-блоков — first_section_offset); нет файла —
                   создан с шапкой findings_header(project);
      "open"     — открытая запись с тем же заголовком уже есть, файл не тронут;
      "appended" — она есть, и в неё дописан `addendum` (перед строкой статуса);
      "skipped"  — файл не UTF-8, не переписываем (см. read_for_rewrite).

    Дедуп — по точному заголовку открытых записей (open_finding_titles), а не
    по подстроке файла. Запись атомарная. OSError не ловится: что делать при
    занятом файле, решает вызывающий.

    Раньше эта вставка была скопирована в шесть скриптов, и каждая копия чинилась
    отдельно: дедуп по заголовкам дошёл до двух из них, code-fence — ни до одной.
    """
    def clean(value):
        return " ".join(mask_secrets(value).splitlines()).strip().replace("<!--", "&lt;!--")
    project, title, priority, context, what, proposal = map(
        clean, (project, title, priority, context, what, proposal))
    if addendum:
        addendum = clean(addendum)
        if addendum.startswith(("## ", "```", "~~~", "**Status:", "**Статус:")):
            addendum = "> " + addendum
    if path.exists():
        text = read_for_rewrite(path)
        if text is None:
            return "skipped"
    else:
        text = ""
    if title in open_finding_titles(text):
        if not addendum:
            return "open"
        atomic_write_text(path, _insert_addendum(text, title, addendum))
        return "appended"
    entry = (
        f"## {today or datetime.now().strftime('%Y-%m-%d')} · {title} [{priority}]\n"
        f"**Context:** {context}\n"
        f"**What:** {what}\n"
        f"**Proposal:** {proposal}\n"
        f"**Status:** open\n\n"
    )
    if not text.strip():
        atomic_write_text(path, findings_header(project) + entry)
        return "created"
    off = first_section_offset(text)
    head, body = (text, "") if off is None else (text[:off], text[off:])
    head = head.rstrip("\n") + "\n\n" if head.strip() else ""
    atomic_write_text(path, head + entry + body)
    return "created"


def load_seen(path: Path, *, strict: bool = False) -> dict:
    """Прочитать seen-стор. В строгом режиме разрешено только отсутствие файла."""
    try:
        data = strict_json(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Expected a JSON object in {path}")
        if strict and any(not isinstance(value, dict) or type(value.get("ts")) not in (int, float)
                          for value in data.values()):
            raise ValueError(f"Invalid delivery record in {path}")
        return data
    except FileNotFoundError:
        return {}
    except (ValueError, OSError):
        if strict:
            raise
        return {}


def _recent_seen(entry, cutoff: float) -> bool:
    ts = entry.get("ts") if isinstance(entry, dict) else None
    return type(ts) in (float, int) and cutoff < ts < float("inf")


def save_seen(path: Path, seen: dict, ttl_days: int = 30, *, now: float | None = None) -> None:
    """Записать только свежие отметки."""
    cutoff = (time.time() if now is None else now) - ttl_days * 86400
    pruned = {k: v for k, v in seen.items() if _recent_seen(v, cutoff)}
    atomic_write_text(path, json.dumps(pruned, ensure_ascii=False, indent=2))


def filter_seen(findings: list, seen: dict, now: float, *,
                project: str | None = None, ttl_days: int = 30) -> list:
    """Вернуть только новые находки. Их регистрирует `register_seen` после записи.
    Для уже виденных освежается ts,
    чтобы стабильные/wontfix-находки не возвращались дублями каждые TTL дней.
    Дедуп и внутри батча (повторный хэш в одном прогоне пропускается).
    При проверке проекта старый ключ допустим только для записей этого проекта."""
    cutoff = now - ttl_days * 86400
    new: list = []
    batch: set[str] = set()
    for f in sorted(findings, key=lambda x: x.get("severity", "P3")):
        h = finding_hash(f)
        key = f"{project}:{h}" if project is not None else h
        entry = seen.get(key)
        if project is not None and not _recent_seen(entry, cutoff):
            legacy = seen.get(h)
            if isinstance(legacy, dict) and legacy.get("project") == project:
                entry = legacy
        if _recent_seen(entry, cutoff):
            if entry.get("verdict") != "rejected":
                seen[key] = {**entry, "ts": now}
            continue
        if h in batch:
            continue
        batch.add(h)
        new.append(f)
    return new


_BLOCK_MARKER_RE = re.compile(r"<!--\s*([^\s:>]+):(begin|end)\b")


def _markdown_lines(text):
    fence = None
    offset = 0
    for line in text.splitlines(keepends=True):
        match = re.match(r"^ {0,3}([`]{3,}|~{3,})(.*)", line)
        if fence:
            if match and match[1].startswith(fence) and not match[2].strip():
                fence = None
        elif match and not (match[1].startswith("`") and "`" in match[2]):
            fence = match[1]
        else:
            yield offset, line
        offset += len(line)


def _section_offsets(text: str) -> list[int]:
    """Protect whole generated blocks, including the preamble before their heading."""
    headings, stack, protected = [], [], []
    for pos, line in _markdown_lines(text):
        if line.startswith("## "):
            headings.append(pos)
        if not line.lstrip().startswith("<!--"):
            continue
        for marker in _BLOCK_MARKER_RE.finditer(line):
            name, kind = marker.groups()
            if kind == "begin":
                stack.append((name, pos, len(headings)))
            elif stack and stack[-1][0] == name:
                _, start, first = stack.pop()
                if first < len(headings):
                    protected.append((first, len(headings), start))
    # An unclosed marker in the header may own the first heading only.
    if stack and headings and stack[0][1] < headings[0]:
        headings[0] = stack[0][1]
    offsets = []
    cursor = 0
    for first, last, start in sorted(protected, key=lambda span: (span[0], span[2])):
        if first < cursor:
            continue
        offsets.extend(headings[cursor:first])
        offsets.append(start)
        cursor = last
    offsets.extend(headings[cursor:])
    return offsets


def first_section_offset(text: str) -> int | None:
    offsets = _section_offsets(text)
    return offsets[0] if offsets else None


def split_findings_blocks(text: str) -> tuple[str, list[str]]:
    """(шапка, список `## `-блоков) с учётом code-fence."""
    offsets = _section_offsets(text)
    if not offsets:
        return text, []
    bounds = offsets + [len(text)]
    return text[:offsets[0]], [text[a:b] for a, b in zip(offsets, bounds[1:])]


_FILE_REF_RE = re.compile(r"(?:файл|file)\s+`?((?:[A-Za-z]:)?[^`\n]+?)`?:", re.IGNORECASE)
# Имена полей — английские по канону (`~/.claude/CLAUDE.md` § Findings), но в
# уже написанных файлах всех проектов лежат русские: генераторы писали их до
# 2026-09-06. Читаем ОБА и будем читать всегда — иначе в день переключения
# дедуп перестанет видеть старые записи и каждая находка заведётся второй раз.
_CTX_RE = re.compile(r"(?m)^\*\*(?:Контекст|Context):\*\*\s*(.+)$")
_WHAT_RE = re.compile(r"(?m)^\*\*(?:Что|What):\*\*\s*(.+)$")
# Канон полей — английский (**Status:**), но генераторы какое-то время писали
# русские. Читаем оба, иначе записи, помеченные вручную, не закрываются.
# Строка статуса — только с начала строки: без якоря под чистку шла и открытая
# запись, цитирующая в тексте чужую строку статуса.
_STATUS_LINE_RE = re.compile(r"(?mi)^\*\*(?:Статус|Status):\*\*[ \t]*(.*)$")


def existing_finding_hashes(findings_md: Path, *, include_closed=False) -> set[str]:
    """Распарсить уже записанные `## ...` блоки FINDINGS.md и вернуть множество
    их `finding_hash`. Реконструируем поля (file, description, category/dimension)
    из строк `**Context:** ... file <file>:<lines> ... category=/dimension=` и
    `**What:** <desc>` — чтобы cross-tool пропускать находку, уже лежащую в файле.
    Русские имена полей (как писали генераторы до 2026-09-06) читаются тоже.
    """
    if findings_md.is_symlink():
        raise ValueError("refusing to read linked journal")
    if not findings_md.exists():
        return set()
    txt = findings_md.read_text(encoding="utf-8", errors="replace")
    _, blocks = split_findings_blocks(txt)
    hashes: set[str] = set()
    for b in blocks:
        if not include_closed and _closed_disposition(b) == "delete":
            continue
        if key := re.search(r"(?m)^<!-- finding:([a-f0-9]{16}) -->$", b):
            hashes.add(key[1])
        m_ctx = _CTX_RE.search(b)
        m_what = _WHAT_RE.search(b)
        if not m_ctx or not m_what:
            continue
        ctx = m_ctx.group(1)
        m_file = _FILE_REF_RE.search(ctx)
        m_kind = re.search(r"(?:category|dimension)=([\w-]+)", ctx)
        f = {
            "file": m_file.group(1) if m_file else "",
            "description": m_what.group(1).strip(),
        }
        if m_kind:
            f["category"] = m_kind.group(1)
        hashes.add(finding_hash(f))
    return hashes


def _closed_disposition(block: str) -> str | None:
    if not block.startswith("## "):
        return None
    statuses = [m[1].strip().lower() for _, line in _markdown_lines(block)
                if (m := _STATUS_LINE_RE.match(line))]
    if len(statuses) != 1:
        return None
    status = statuses[0]
    if re.match(r"(wontfix|deferred)\b", status):
        return "archive"
    if re.match(r"(done|superseded)\b", status):
        return "archive" if re.search(r"\b(wontfix|deferred)\b", status) else "delete"
    return None


def _archive_blocks(project_dir: Path, blocks: list[str]) -> bool:
    """Дописать отклонённые записи в начало FINDINGS-archive.md (под шапку).
    False — архив не записан, и вызывающий обязан оставить записи на месте."""
    arch = project_dir / "FINDINGS-archive.md"
    if arch.exists():
        text = read_for_rewrite(arch)
        if text is None:
            return False
    else:
        text = f"# Findings archive — {project_dir.name}\n"
    off = first_section_offset(text)
    head, body = (text[:off], text[off:]) if off is not None else (text, "")
    entries = "".join(b.rstrip() + "\n\n" for b in blocks)
    atomic_write_text(arch, (head.rstrip("\n") + "\n\n" + entries + body).rstrip() + "\n")
    return True


@_under_findings_lock
def cleanup_findings_md(project_dir: Path) -> int:
    """Убрать из FINDINGS.md закрытые записи. Выполненные (done|superseded) удаляются, отклонённые
    (wontfix|deferred) переносятся в FINDINGS-archive.md. Раньше wontfix тоже
    просто удалялся — а денилист ревьюера строится из архива, и через 30 дней
    (TTL seen) тот же false positive заводился снова. Порядок append→delete:
    сбой между шагами даёт дубль, а не потерю. Возвращает число убранных
    блоков. Файлы пишутся атомарно."""
    f = project_dir / "FINDINGS.md"
    if not f.exists():
        return 0
    txt = read_for_rewrite(f)
    if txt is None:
        return 0
    header, parts = split_findings_blocks(txt)
    if not parts:
        return 0
    kept, rejected = [], []
    removed = 0
    for e in parts:
        disposition = _closed_disposition(e)
        if disposition is None:
            kept.append(e)
            continue
        removed += 1
        if disposition == "archive":
            rejected.append(e)
    if removed == 0:
        return 0
    if rejected and not _archive_blocks(project_dir, rejected):
        return 0
    atomic_write_text(f, header + "".join(kept))
    return removed
