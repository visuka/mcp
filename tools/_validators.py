# tools/_validators.py
"""Complete Pydantic validation schemas for all MCP tool inputs."""
from __future__ import annotations
import re
from pathlib import Path
from typing import Optional, Sequence, Dict, Any, List, Literal

try:
    from pydantic import BaseModel, Field, field_validator, model_validator, ConfigDict
    from pydantic_core import PydanticCustomError
    PYDANTIC_AVAILABLE = True
except ImportError:
    PYDANTIC_AVAILABLE = False
    BaseModel = object  # type: ignore
    def Field(*args, **kwargs): return None  # type: ignore
    def field_validator(*args, **kwargs):  # type: ignore
        def decorator(func): return func
        return decorator
    def model_validator(*args, **kwargs):  # type: ignore
        def decorator(func): return func
        return decorator
    PydanticCustomError = ValueError  # type: ignore
    ConfigDict = dict  # type: ignore

from ._helpers import REPO_ROOT, ToolError, DEFAULT_MAX_BYTES

# Configuration constants
MAX_PATH_LENGTH = 500
MAX_CONTENT_BYTES = DEFAULT_MAX_BYTES
MAX_QUERY_LENGTH = 10000
MAX_CMD_TIMEOUT = 600
MAX_PROMPT_LENGTH = 32768

ALLOWED_COMMANDS = {
    "python", "python3", "pip", "pip3", "pytest",
    "ruff", "black", "git", "ollama",
}


# ==============================
# Path Validation
# ==============================

class SafePathInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    path: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v or not v.strip():
            raise PydanticCustomError("empty_path", "Path cannot be empty")
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())


class SafePathPair(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    src: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    dst: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    
    @field_validator("src", "dst")
    @classmethod
    def validate_paths_sandbox(cls, v: str) -> str:
        if not v or not v.strip():
            raise PydanticCustomError("empty_path", "Path cannot be empty")
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())


# ==============================
# File Content Validation
# ==============================

class FileContentInput(BaseModel):
    content: str = Field(..., min_length=0, max_length=MAX_CONTENT_BYTES)
    encoding: str = Field(default="utf-8", pattern="^(utf-8|utf8|ascii|latin-1|iso-8859-1)$")
    
    @field_validator("content")
    @classmethod
    def check_binary_content(cls, v: str) -> str:
        if "\x00" in v:
            raise PydanticCustomError("binary_content", "Content contains null bytes")
        return v
    
    @model_validator(mode="after")
    def check_size(self) -> "FileContentInput":
        if len(self.content.encode(self.encoding)) > MAX_CONTENT_BYTES:
            raise PydanticCustomError("content_too_large", f"Content exceeds {MAX_CONTENT_BYTES} bytes")
        return self


class FileWriteInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    path: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    content: str = Field(..., min_length=0, max_length=MAX_CONTENT_BYTES)
    mode: Literal["overwrite", "append"] = Field(default="overwrite")
    overwrite: bool = Field(default=False)
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v or not v.strip():
            raise PydanticCustomError("empty_path", "Path cannot be empty")
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())
    
    @field_validator("content")
    @classmethod
    def check_binary(cls, v: str) -> str:
        if "\x00" in v:
            raise PydanticCustomError("binary_content", "Binary content not allowed")
        return v


class FileReadInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    path: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    start_line: Optional[int] = Field(default=None, ge=1)
    end_line: Optional[int] = Field(default=None, ge=1)
    max_bytes: int = Field(default=DEFAULT_MAX_BYTES, ge=1, le=10*1024*1024)
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v or not v.strip():
            raise PydanticCustomError("empty_path", "Path cannot be empty")
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())
    
    @model_validator(mode="after")
    def validate_line_range(self) -> "FileReadInput":
        if self.start_line and self.end_line and self.start_line > self.end_line:
            raise PydanticCustomError("invalid_line_range", "start_line must be <= end_line")
        return self


class DirectoryListInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    path: str = Field(default=".", min_length=0, max_length=MAX_PATH_LENGTH)
    recursive: bool = Field(default=False)
    glob: Optional[str] = Field(default=None, max_length=200)
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v:
            return "."
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())
    
    @field_validator("glob")
    @classmethod
    def validate_glob_pattern(cls, v: Optional[str]) -> Optional[str]:
        if v and (".." in v or v.startswith("/")):
            raise PydanticCustomError("invalid_glob", "Glob pattern cannot contain path traversal")
        return v


class SearchTextInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    query: str = Field(..., min_length=1, max_length=500)
    path: str = Field(default=".", min_length=0, max_length=MAX_PATH_LENGTH)
    glob: str = Field(default="**/*", max_length=200)
    case_sensitive: bool = Field(default=False)
    max_hits: int = Field(default=50, ge=1, le=500)
    
    @field_validator("query")
    @classmethod
    def validate_query(cls, v: str) -> str:
        if not v.strip():
            raise PydanticCustomError("empty_query", "Search query cannot be empty")
        return v.strip()
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v:
            return "."
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())


# ==============================
# Command Execution Validation
# ==============================

class CommandInput(BaseModel):
    cmd: List[str] = Field(..., min_length=1)
    cwd: str = Field(default=".", min_length=0, max_length=MAX_PATH_LENGTH)
    timeout: int = Field(default=60, ge=1, le=MAX_CMD_TIMEOUT)
    env: Optional[Dict[str, str]] = Field(default=None)
    
    @field_validator("cmd")
    @classmethod
    def validate_command_allowlist(cls, v: List[str]) -> List[str]:
        if not v or not v[0].strip():
            raise PydanticCustomError("empty_command", "Command cannot be empty")
        exe = Path(v[0]).name.lower()
        if exe not in ALLOWED_COMMANDS:
            raise PydanticCustomError("command_not_allowed", f"Command '{exe}' not in allowlist")
        return v
    
    @field_validator("cwd")
    @classmethod
    def validate_cwd_sandbox(cls, v: str) -> str:
        if not v:
            return "."
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("cwd_outside_sandbox", f"cwd outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())
    
    @field_validator("env")
    @classmethod
    def validate_env(cls, v: Optional[Dict[str, str]]) -> Optional[Dict[str, str]]:
        if v:
            blocked = {"PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "PYTHONPATH"}
            for key in v.keys():
                if key.upper() in blocked:
                    raise PydanticCustomError("env_var_blocked", f"Cannot override: {key}")
        return v


# ==============================
# Ollama Validation
# ==============================

class OllamaGenerateInput(BaseModel):
    model: str = Field(..., min_length=1, max_length=100, pattern="^[a-zA-Z0-9_/.:--]+$")
    prompt: str = Field(..., min_length=1, max_length=MAX_PROMPT_LENGTH)
    options: Optional[Dict[str, Any]] = Field(default=None)
    timeout: int = Field(default=600, ge=30, le=3600)
    
    @field_validator("model")
    @classmethod
    def validate_model_name(cls, v: str) -> str:
        if ".." in v or v.startswith("/") or v.startswith("\\"):
            raise PydanticCustomError("invalid_model_name", "Model name cannot contain path traversal")
        return v.strip()
    
    @field_validator("prompt")
    @classmethod
    def validate_prompt(cls, v: str) -> str:
        if not v.strip():
            raise PydanticCustomError("empty_prompt", "Prompt cannot be empty")
        return v


class OllamaModelInput(BaseModel):
    model: str = Field(..., min_length=1, max_length=100, pattern="^[a-zA-Z0-9_/.:--]+$")
    
    @field_validator("model")
    @classmethod
    def validate_model_name(cls, v: str) -> str:
        if ".." in v or v.startswith("/"):
            raise PydanticCustomError("invalid_model_name", "Invalid model name")
        return v.strip()


# ==============================
# Patch/Diff Validation
# ==============================

class PatchInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    path: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    unified_diff: str = Field(..., min_length=10, max_length=1024*1024)
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v or not v.strip():
            raise PydanticCustomError("empty_path", "Path cannot be empty")
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())
    
    @field_validator("unified_diff")
    @classmethod
    def validate_diff_format(cls, v: str) -> str:
        if not v.strip().startswith("@@") and not v.strip().startswith("---"):
            raise PydanticCustomError("invalid_diff", "Diff must be in unified format")
        return v


# ==============================
# Database Validation
# ==============================

class DatabaseQueryInput(BaseModel):
    query: str = Field(..., min_length=1, max_length=MAX_QUERY_LENGTH)
    params: Optional[Dict[str, Any]] = Field(default=None)
    db_key: str = Field(default="postgres", min_length=1, max_length=50, pattern="^[a-zA-Z0-9_]+$")
    fetch: Literal["one", "all", "none"] = Field(default="all")
    
    @field_validator("query")
    @classmethod
    def validate_query_format(cls, v: str) -> str:
        query = v.strip().rstrip(";")
        if not query:
            raise PydanticCustomError("empty_query", "Query cannot be empty")
        dangerous = ["DROP TABLE", "TRUNCATE", "DELETE FROM", "ALTER USER", "GRANT", "REVOKE"]
        query_upper = query.upper()
        for pattern in dangerous:
            if pattern in query_upper and "SELECT" not in query_upper:
                raise PydanticCustomError("dangerous_query", f"Potentially dangerous: {pattern}")
        return query
    
    @field_validator("params")
    @classmethod
    def validate_params(cls, v: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if v:
            for key in v.keys():
                if not isinstance(key, str):
                    raise PydanticCustomError("invalid_params", "Parameter keys must be strings")
        return v


class DatabaseExecuteInput(BaseModel):
    query: str = Field(..., min_length=1, max_length=MAX_QUERY_LENGTH)
    params: Optional[Dict[str, Any]] = Field(default=None)
    db_key: str = Field(default="postgres", min_length=1, max_length=50, pattern="^[a-zA-Z0-9_]+$")
    
    @field_validator("query")
    @classmethod
    def validate_write_query(cls, v: str) -> str:
        query = v.strip().rstrip(";")
        if not query:
            raise PydanticCustomError("empty_query", "Query cannot be empty")
        if query.upper().startswith("SELECT"):
            raise PydanticCustomError("select_on_write", "Use db_query for SELECT operations")
        return query
    
    @field_validator("params")
    @classmethod
    def validate_params(cls, v: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if v:
            for key in v.keys():
                if not isinstance(key, str):
                    raise PydanticCustomError("invalid_params", "Parameter keys must be strings")
        return v


class DatabaseSchemaInput(BaseModel):
    table: Optional[str] = Field(default=None, min_length=0, max_length=100, pattern="^[a-zA-Z0-9_]+$")
    db_key: str = Field(default="postgres", min_length=1, max_length=50, pattern="^[a-zA-Z0-9_]+$")


# ==============================
# Text Replacement Validation
# ==============================

class ReplaceTextInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    path: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    find: str = Field(..., min_length=1, max_length=10000)
    replace: str = Field(default="", max_length=10000)
    count: Optional[int] = Field(default=None, ge=0)
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v or not v.strip():
            raise PydanticCustomError("empty_path", "Path cannot be empty")
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())


class ReplaceRegexInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    path: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    pattern: str = Field(..., min_length=1, max_length=1000)
    replace: str = Field(default="", max_length=10000)
    count: Optional[int] = Field(default=None, ge=0)
    flags: int = Field(default=0, ge=0, le=100)
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v or not v.strip():
            raise PydanticCustomError("empty_path", "Path cannot be empty")
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())
    
    @field_validator("pattern")
    @classmethod
    def validate_regex_pattern(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as e:
            raise PydanticCustomError("invalid_regex", f"Invalid regex: {e}")
        return v


class InsertAtLineInput(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    path: str = Field(..., min_length=1, max_length=MAX_PATH_LENGTH)
    line_no: int = Field(..., ge=1)
    content: str = Field(..., min_length=0, max_length=MAX_CONTENT_BYTES)
    
    @field_validator("path")
    @classmethod
    def validate_path_sandbox(cls, v: str) -> str:
        if not v or not v.strip():
            raise PydanticCustomError("empty_path", "Path cannot be empty")
        v = v.strip()
        p = Path(v)
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        else:
            p = p.resolve()
        try:
            p.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise PydanticCustomError("path_outside_sandbox", f"Path outside sandbox: {p}")
        return str(p.relative_to(REPO_ROOT).as_posix())


# ==============================
# Validation Helper
# ==============================

def validate_input(schema_cls: type[BaseModel], **kwargs) -> Dict[str, Any]:
    """Validate input against Pydantic schema. Returns validated dict or raises ToolError."""
    if not PYDANTIC_AVAILABLE:
        return kwargs
    try:
        instance = schema_cls(**kwargs)
        if hasattr(instance, "model_dump"):
            return instance.model_dump(exclude_unset=True)
        else:
            return {k: v for k, v in instance.__dict__.items() if v is not None}
    except Exception as e:
        if hasattr(e, "errors") and callable(e.errors):
            errors = e.errors()
            msg = "; ".join(f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in errors)
            raise ToolError(f"Input validation failed: {msg}")
        raise ToolError(f"Validation error: {str(e)}")


def validate_path(path: str) -> str:
    return validate_input(SafePathInput, path=path)["path"]


def validate_paths(src: str, dst: str) -> tuple[str, str]:
    validated = validate_input(SafePathPair, src=src, dst=dst)
    return validated["src"], validated["dst"]


__all__ = [
    "validate_input", "validate_path", "validate_paths",
    "SafePathInput", "SafePathPair", "FileContentInput", "FileWriteInput",
    "FileReadInput", "DirectoryListInput", "SearchTextInput", "CommandInput",
    "OllamaGenerateInput", "OllamaModelInput", "PatchInput",
    "DatabaseQueryInput", "DatabaseExecuteInput", "DatabaseSchemaInput",
    "ReplaceTextInput", "ReplaceRegexInput", "InsertAtLineInput",
]