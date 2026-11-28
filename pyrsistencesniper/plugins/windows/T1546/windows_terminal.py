"""Command lines declared by the profiles of a user's Windows Terminal settings."""

from __future__ import annotations

import json
import re

from pyrsistencesniper.core.filesystem import read_bounded
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_SETTINGS_LOCATIONS: tuple[str, ...] = (
    r"AppData\Local\Packages"
    r"\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json",
    r"AppData\Local\Packages"
    r"\Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe\LocalState\settings.json",
    r"AppData\Local\Microsoft\Windows Terminal\settings.json",
)
_MAX_SETTINGS_BYTES = 4 << 20
_JSONCPP_STACK_LIMIT = 1000
# Root, profiles, list, profile: deeper containers hold nothing the check reads.
_PROFILE_DEPTH = 4
_STRING_OR_BRACKET_RE = re.compile(r'"(?:[^"\\]|\\.)*+"|[\[\]{}]', re.DOTALL)

_OPENING_BRACKETS: frozenset[str] = frozenset("{[")
_CLOSING_BRACKETS: frozenset[str] = frozenset("}]")
_STRUCTURAL_TOKENS: frozenset[str] = frozenset("{}[],:")
# The space keeps a stray token after the number from joining it, as in 1.2.3.
_NUMBER_PLACEHOLDER = "0 "

# jsoncpp reads a sign before I, and a slash with the character after it, as one token.
_TOKEN_RE = re.compile(
    rf"[{re.escape(''.join(sorted(_STRUCTURAL_TOKENS)))}]"
    r"|(?P<whitespace>[ \t\r\n]++)"
    r"|[-+]I"
    r"|(?P<integer>-[0-9]*+(?![.eE])|[0-9]++(?![.eE]))"
    r'|(?P<string>"(?:[^"\\]|\\.)*+(?:"|\\)?)'
    r"|(?P<comment>//[^\r\n]*+|/\*.*?(?:\*/|\Z))"
    r"|/.?|true|false|null"
    r"|(?P<number>(?=[-+0-9])[-+]?(?P<mantissa>[0-9]*+)"
    r"(?:\.(?P<fraction>[0-9]*+))?"
    r"(?:[eE][-+]?(?P<exponent>[0-9]*+))?)"
    r"|.",
    re.DOTALL,
)
_UNICODE_ESCAPE = r"\\u(?P<code_unit>[0-9A-Fa-f]{4})"
_ESCAPE_RE = re.compile(rf"{_UNICODE_ESCAPE}|\\.", re.DOTALL)
_UNICODE_ESCAPE_RE = re.compile(_UNICODE_ESCAPE)
_HIGH_SURROGATES = range(0xD800, 0xDC00)
_LOW_SURROGATES = range(0xDC00, 0xE000)
_SURROGATE_PAYLOAD_MASK = 0x3FF


def _paired_surrogates(string: str) -> str:
    """Return a string token with each high surrogate escape paired as jsoncpp does."""
    pieces: list[str] = []
    copied = position = 0
    while (escape := _ESCAPE_RE.search(string, position)) is not None:
        position = escape.end()
        code_unit = escape["code_unit"]
        if code_unit is None or int(code_unit, 16) not in _HIGH_SURROGATES:
            continue
        second_half = _UNICODE_ESCAPE_RE.match(string, position)
        if second_half is None:
            raise ValueError("jsoncpp refuses a high surrogate without its pair")
        position = second_half.end()
        second_unit = int(second_half["code_unit"], 16)
        if second_unit not in _LOW_SURROGATES:
            low_half = _LOW_SURROGATES.start | (second_unit & _SURROGATE_PAYLOAD_MASK)
            pieces.extend((string[copied : second_half.start()], f"\\u{low_half:04x}"))
            copied = position
    pieces.append(string[copied:])
    return "".join(pieces)


def _json_token(token_match: re.Match[str]) -> str:
    """Return a token as JSON text Python decodes to the value jsoncpp decodes."""
    kind = token_match.lastgroup
    if kind == "string":
        return _paired_surrogates(token_match[0])
    if kind == "integer":
        return _NUMBER_PLACEHOLDER
    if kind != "number":
        return token_match[0]
    exponent = token_match["exponent"]
    has_mantissa_digit = bool(token_match["mantissa"] or token_match["fraction"])
    if has_mantissa_digit and (exponent is None or exponent):
        return _NUMBER_PLACEHOLDER
    return token_match[0]


def _as_strict_json(text: str) -> str:
    """Rewrite the root value of jsoncpp settings into JSON with the same strings."""
    kept: list[str] = []
    containers: list[bool] = []
    previous = ""
    pending_comma: int | None = None
    in_object = after_member_name = member_value_ended = after_comment = False
    for token_match in _TOKEN_RE.finditer(text):
        kind = token_match.lastgroup
        if kind == "whitespace":
            kept.append(token_match[0])
            continue
        if kind == "comment":
            if after_member_name:
                raise ValueError("jsoncpp refuses a comment before a member's colon")
            after_comment = True
            continue
        if after_comment and member_value_ended and token_match[0] != "}":
            # jsoncpp's readObject takes the token after a value's comments as a comma.
            lexeme = ","
        else:
            lexeme = _json_token(token_match)
        if len(containers) >= _JSONCPP_STACK_LIMIT and lexeme not in _CLOSING_BRACKETS:
            raise ValueError("jsoncpp refuses nesting past its stack limit")
        after_member_name = in_object and previous in ("{", ",") and lexeme != "}"
        if lexeme in _CLOSING_BRACKETS:
            if after_comment and not in_object and previous in ("[", ","):
                raise ValueError("jsoncpp refuses a comment before an array's end")
            if pending_comma is not None:
                kept[pending_comma] = ""
            del containers[-1:]
            in_object = bool(containers) and containers[-1]
        elif lexeme in _OPENING_BRACKETS:
            in_object = lexeme == "{"
            containers.append(in_object)
        member_value_ended = in_object and (
            lexeme in _CLOSING_BRACKETS
            or (previous == ":" and lexeme not in _STRUCTURAL_TOKENS)
        )
        is_trailing_candidate = lexeme == "," and previous not in _OPENING_BRACKETS
        pending_comma = len(kept) if is_trailing_candidate else None
        previous = lexeme
        after_comment = False
        kept.append(lexeme)
        if not containers:
            break
    return "".join(kept)


def _refuse_constant(constant: str) -> object:
    """Raise for NaN and Infinity, which Python's json reads and jsoncpp refuses."""
    raise ValueError(f"jsoncpp refuses {constant}")


def _below_profiles_as_zero(strict_json: str) -> str:
    """Return strict JSON with each container nested below a profile replaced by 0."""
    pieces: list[str] = []
    kept_until = depth = 0
    for token in _STRING_OR_BRACKET_RE.finditer(strict_json):
        if token[0] in _OPENING_BRACKETS:
            depth += 1
            if depth == _PROFILE_DEPTH + 1:
                pieces.append(strict_json[kept_until : token.start()])
        elif token[0] in _CLOSING_BRACKETS:
            if depth == _PROFILE_DEPTH + 1:
                pieces.append("0")
                kept_until = token.end()
            depth -= 1
    pieces.append(strict_json[kept_until:])
    return "".join(pieces)


def _parsed_settings(text: str) -> object:
    """Parse settings.json as Windows Terminal does, an empty file declaring nothing."""
    if not text:
        return {}
    # jsoncpp allows raw control characters in strings.
    decoder = json.JSONDecoder(strict=False, parse_constant=_refuse_constant)
    # Python 3.11 decodes nesting near jsoncpp's limit past its recursion limit.
    return decoder.decode(_below_profiles_as_zero(_as_strict_json(text)))


def _terminal_profiles(settings: object) -> list[object]:
    """Return the profile defaults, then each listed profile, of a settings file."""
    profiles = settings.get("profiles") if isinstance(settings, dict) else None
    if isinstance(profiles, list):
        return profiles
    if not isinstance(profiles, dict):
        return []
    listed = profiles.get("list")
    return [
        profiles.get("defaults"),
        *(listed if isinstance(listed, list) else ()),
    ]


def _commandline(terminal_profile: object) -> str:
    """Return the command line a Terminal profile declares, or an empty string."""
    if not isinstance(terminal_profile, dict):
        return ""
    commandline = terminal_profile.get("commandline")
    return commandline if isinstance(commandline, str) else ""


@register_plugin
class WindowsTerminal(WindowsPlugin):
    """Reports each profile command line in a user's Windows Terminal settings."""

    definition = CheckDefinition(
        id="windows_terminal",
        technique="Windows Terminal Custom Profiles",
        mitre_id="T1546",
        description=(
            "A command line in a user's Windows Terminal settings.json runs each time "
            "a tab or pane opens with its profile. One in profiles.defaults runs for "
            "every profile that sets none of its own."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every command line declared in a user's Windows Terminal settings."""
        findings: list[Finding] = []
        for user_profile in self.context.user_profiles:
            for location in _SETTINGS_LOCATIONS:
                settings_path = f"{user_profile.home}\\{location}"
                findings.extend(
                    self.make_finding(
                        path=settings_path, value=commandline, access=AccessLevel.USER
                    )
                    for commandline in self._commandlines(settings_path)
                )
        return findings

    def _commandlines(self, settings_path: str) -> list[str]:
        """Return the command lines one settings.json declares, its defaults first."""
        host_path = self.filesystem.resolve_file(settings_path)
        if host_path is None:
            return []
        try:
            raw_bytes = read_bounded(host_path, _MAX_SETTINGS_BYTES)
            settings = _parsed_settings(raw_bytes.decode("utf-8-sig"))
        except (OSError, ValueError) as error:
            record_artifact_failure(self.definition.id, settings_path, error)
            return []
        return [
            commandline
            for commandline in map(_commandline, _terminal_profiles(settings))
            if commandline
        ]
