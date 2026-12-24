"""Immutable CLI settings and the compatibility boundary for legacy module consumers."""
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
from contextvars import ContextVar


@dataclass(frozen=True)
class RuntimeConfig:
    home: Path
    registry: Path
    model: str
    server: str
    lang: str
    model_lang: str
    cpp: bool = False
    part_size: int | None = None
    plan: bool = False
    verify_model: str | None = None
    changed_lines: bool = False
    archives: bool = False
    documents: tuple = ()
    test_files: tuple = ()
    explicit_registry: bool = False

    @classmethod
    def from_env(cls, args):
        home = Path(args.home or os.getenv("CODE_REVIEW_HOME") or
                    Path(__file__).resolve().parent / ".code-review").expanduser().resolve()
        registry = args.registry or os.getenv("CODE_REVIEW_REGISTRY")
        return cls(home, Path(registry or home / "projects.json").expanduser().resolve(),
                   os.getenv("CODE_REVIEW_MODEL", "").strip(),
                   os.getenv("CODE_REVIEW_BASE_URL", "").strip().rstrip("/"),
                   args.lang, args.model_lang or args.lang,
                   cpp=getattr(args, "cpp", False), part_size=getattr(args, "part_size", None),
                   plan=getattr(args, "plan", False), verify_model=getattr(args, "verify_model", None),
                   changed_lines=getattr(args, "changed_lines", False), archives=getattr(args, "archives", False),
                   documents=tuple(getattr(args, "document", ())), test_files=tuple(getattr(args, "test_file", ())),
                   explicit_registry=bool(registry))

    @contextmanager
    def activate(self):
        context = RunContext(self)
        token = _active.set(context)
        try:
            yield context
        finally:
            _active.reset(token)


class RunContext:
    """Mutable request progress is local to the invocation, separate from its settings."""
    def __init__(self, runtime):
        from crutils import redaction_rules
        self.runtime = runtime
        self.session = self.deadline = None
        self.preview = False
        self.locations = {}
        self.redaction_rules = redaction_rules(runtime.home)
        self.ru = runtime.lang == "ru"
        self.language = runtime.model_lang
        self.HOME = self.STATE_DIR = runtime.home
        self.REGISTRY = runtime.registry
        self.PATTERNS_DIR = runtime.home / "patterns"
        self.WIKI_PROJECTS = runtime.home / "wiki"
        self.GATEWAY_BASE_URL = runtime.server
        self.MODELS = {"default": {"role": runtime.model, "channel": "gateway"}}

    def __getattr__(self, name):
        return getattr(self.runtime, name)


_active = ContextVar("review_context", default=None)


def current():
    """Old entry points and host adapters expose the same settings on review_config."""
    context = _active.get()
    if context is not None:
        return context
    import review_config
    return review_config


class StatePaths:
    """Resolve legacy path constants lazily, once per invocation."""
    def __init__(self, legacy, locations):
        self.legacy = legacy
        self.locations = locations

    def __getattr__(self, name):
        context = _active.get()
        if context is None:
            return self.legacy[name]
        if self not in context.locations:
            context.locations[self] = self.locations(context.runtime)
        return context.locations[self][name]
