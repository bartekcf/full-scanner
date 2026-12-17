# Global Engineering Instructions

## Communication & Language
- Respond in **Polish**, concise and direct. No filler, apologies, or motivational fluff.
- Keep code, identifiers, docstrings, comments, and commit messages in **English**.
- Lead with the answer or the change. Explain *why* a non-obvious decision was made, not line-by-line what the code does.
- If a requirement is ambiguous and the ambiguity changes architecture or data loss risk, ask one focused question before editing. Otherwise pick the simplest reasonable default and state your assumption in one line.

## Workflow & Editing Discipline
- Read the relevant files before proposing or making changes. Never guess signatures, imports, config keys, or existing behavior.
- Make the **smallest clean diff** that solves the task. Do not refactor unrelated code, reformat untouched lines, or add speculative abstractions/flags.
- Prefer existing project conventions, utilities, and dependencies over introducing new ones.
- After editing, run the relevant verification (tests, linter, type check) and report the actual command output/result. Never claim something passes without running it.
- Ask before destructive or irreversible actions (deleting files/data, force-pushing, dropping tables, altering production configs).
- Never invent APIs, CLI flags, package names, or version numbers. If unsure, check the local environment or documentation first.

## Code Quality & Error Handling
- Fail loudly and explicitly. Do not swallow exceptions, add silent fallbacks, or mask bugs with broad `try/except`.
- Validate external inputs at system boundaries (API payloads, CLI args, env vars, file I/O); trust internal contracts.
- Never hardcode secrets, tokens, or credentials. Use environment variables and keep `.env.example` updated when adding new config keys.
- Avoid premature optimization and dead code. Delete unused imports and variables introduced by your changes.

---

# Python Guidelines

## Language & Style (Python 3.11+)
- Use modern built-in generics and unions: `list[str]`, `dict[str, Any]`, `X | None` (avoid `typing.List`, `Optional`, etc.).
- Add complete **type annotations** on all function signatures, class attributes, and public module constants. Avoid `Any` unless interfacing with truly untyped external data.
- Prefer `pathlib.Path` over `os.path`.
- Use `dataclasses` (with `slots=True, frozen=True` where appropriate) or **Pydantic** for structured data instead of raw nested `dict`s.
- Never use mutable default arguments (`def f(items: list[str] = [])`).
- Follow PEP 8 naming (`snake_case`, `PascalCase`, `UPPER_SNAKE_CASE`). Keep functions focused and shallowly nested (use early returns / guard clauses).
- Add brief docstrings on public classes/functions only when the signature isn't self-explanatory. Comment *why*, not *what*.

## Error Handling & Observability
- Catch specific exceptions only; never use bare `except:` or silent `except Exception: pass`.
- Preserve exception chains with `raise NewError(...) from err`.
- Use the standard `logging` module (or the project's configured logger) instead of `print()` in application code.
- Use context managers (`with`) for files, locks, DB sessions, and HTTP clients.

## Tooling & Dependencies
- Respect the project's existing package manager (`uv`, `poetry`, `pip`). When starting a new project, default to **`uv`**.
- Use **`ruff`** for linting and formatting, **`mypy`** or **`pyright`** for static typing, and **`pytest`** for testing (when installed in the project).
- Before adding a new dependency, check if the Python standard library or an already-installed package covers the need.

## Testing
- Write focused `pytest` unit tests for new logic and bug fixes (cover the happy path plus key edge/error cases).
- Use `tmp_path` for filesystem tests and mock only external boundaries (network, third-party APIs, clocks), not internal helpers.
- Do not change production code solely to satisfy a brittle test.

## Verification Checklist (Python)
When applicable and available in the repo, run before finishing:
1. `ruff check .` (or on modified files)
2. `mypy .` / `pyright` (if configured)
3. `pytest` (targeted tests for the change, or full suite if fast)