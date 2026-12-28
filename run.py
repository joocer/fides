import argparse
import bisect
import json
import os
import sys
from collections import Counter
from typing import Any
from typing import Dict
from typing import Iterator
from typing import List
from typing import Optional
from typing import Tuple
from urllib.error import URLError
from urllib.request import Request, urlopen

import identifiers
import report as reporting
from ruleset import Ruleset
from ruleset import RulesError

RULE_URL: str = "https://raw.githubusercontent.com/mabel-dev/optyk-fides/main/rules/secrets.toml"

# The ruleset that ships beside this script. Used unless a rules file or URL
# is named, so a given copy of the scanner always runs the rules it shipped
# with rather than whatever is on main today.
BUNDLED_RULES: str = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "rules", "secrets.toml"
)

# Files larger than this are skipped: a secret is rarely in a 10 MB file, and
# a minified bundle or data dump that size is slow to scan and noisy.
MAX_FILE_SIZE = 10 * 1024 * 1024

# Directories never descended into. Matched against each directory name.
SKIP_DIRECTORIES = {
    ".git",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".coverage",
    "dist",
    "build",
    ".tox",
    ".venv",
    "venv",
    "site-packages",
    # Vendored third-party source. Upstream projects ship test
    # certificates and credential-shaped fixtures that are not the
    # scanned repository's secrets to rotate.
    "third_party",
    "third-party",
    "vendor",
    "vendored",
    "external",
}

# Findings at these importance levels are reported but do not fail the scan.
WARN_IMPORTANCES = {"low", "medium", "info"}

# A rule at this importance is an allowlist, not a detection. Anything it
# matches is a credential that is public by design - a vendor's documented
# example key, an emulator's fixed key. Other rules still run against the
# line; their findings are suppressed and the suppression is reported, so an
# allowlisted credential is visibly accounted for rather than silently
# missing. See KNOWN_PUBLIC in the ruleset.
IGNORE_IMPORTANCE = "ignored"


def _is_binary_file(file_path: str) -> bool:
    """Check if a file is binary by reading a small chunk."""
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(1024)
            return b"\0" in chunk
    except (OSError, PermissionError):
        return True


def _should_skip_file(file_path: str) -> bool:
    """Check if a file should be skipped based on its extension or path."""
    skip_extensions = {
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dll",
        ".exe",
        ".bin",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".7z",
        ".rar",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".ico",
        ".svg",
        ".mp3",
        ".mp4",
        ".avi",
        ".mov",
        ".wav",
    }

    # Check extension
    _, ext = os.path.splitext(file_path.lower())
    if ext in skip_extensions:
        return True

    # Check if file is in skip directories
    path_parts = file_path.split(os.sep)
    if any(part in SKIP_DIRECTORIES for part in path_parts):
        return True

    return False


def iter_files(root: str) -> Iterator[str]:
    """
    Yield the path, relative to `root`, of every regular file under it.

    Dotfiles and dot-directories are included: `.env`, `.aws/credentials`
    and `.npmrc` are where secrets are most often left. Directories in
    SKIP_DIRECTORIES are not descended into. Symbolic links are not
    followed, whether to a file or a directory, so a scan cannot leave the
    tree it was pointed at or loop on a cycle.
    """
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        subdirectories[:] = sorted(d for d in subdirectories if d not in SKIP_DIRECTORIES)
        for name in sorted(files):
            full_path = os.path.join(directory, name)
            if os.path.islink(full_path) or not os.path.isfile(full_path):
                continue
            yield os.path.relpath(full_path, root)


def download_file(url: str, timeout: int = 30) -> Optional[str]:
    """
    Downloads a file given a URL and returns its content as a string.

    Parameters:
        url: str
            URL of the file to download.
        timeout: int
            Timeout in seconds for the request (default: 30).

    Returns:
        Content of the file as a string if successful, otherwise None.
    """
    try:
        request = Request(url, headers={"User-Agent": "Optyk-Fides/1.0"})
        with urlopen(request, timeout=timeout) as response:
            if response.status == 200:
                return response.read().decode("utf-8")
    except URLError:
        return None
    return None


def redact(value: str) -> str:
    """
    Mask a matched value so a scan log never becomes a second copy of the
    secret, while leaving enough shape to find it in the file.
    """
    length = len(value)
    if length <= 4:
        return "*" * length
    keep = 4 if length >= 16 else 2
    # Cap the mask so a long token does not push the useful part off screen.
    stars = min(length - (2 * keep), 12)
    return f"{value[:keep]}{'*' * stars}{value[-keep:]}"


def redact_line(line: bytes, spans: List[Tuple[int, int]]) -> str:
    """
    Return the line with every matched span redacted.

    Every match on the line is masked, not just the one a finding is about:
    a line holding two secrets must not print the second one in full in the
    first one's context. Overlapping spans are merged and masked as one.
    """
    merged: List[List[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])

    out, cursor = [], 0
    for start, end in merged:
        out.append(line[cursor:start].decode("utf-8", errors="replace"))
        out.append(redact(line[start:end].decode("utf-8", errors="replace")))
        cursor = end
    out.append(line[cursor:].decode("utf-8", errors="replace"))
    return "".join(out)


def severity_of(importance: str) -> str:
    """Map a rule's `importance` meta onto how the scanner treats it."""
    if importance == IGNORE_IMPORTANCE:
        return "ignored"
    if importance in WARN_IMPORTANCES:
        return "warning"
    return "error"


def scan_line(
    rules: Ruleset, file_name: str, line_number: int, raw_line: str
) -> List[Dict[str, Any]]:
    """
    Match one line and describe everything the rules found on it.

    A line matched by an allowlist rule still gets scanned by everything else;
    the resulting findings are downgraded to "ignored" and carry the allowlist
    entry that excused them, rather than being dropped on the floor.
    """
    stripped = raw_line.strip()
    if len(stripped) <= 1:
        return []

    findings: List[Dict[str, Any]] = []
    indent = len(raw_line) - len(raw_line.lstrip())

    def column_of(offset: int) -> int:
        # Tyran's offsets count UTF-8 bytes; editors and GitHub count characters
        return indent + len(data[:offset].decode("utf-8", errors="replace")) + 1

    data = stripped.encode("utf-8")
    matches = rules.match(data)
    if not matches:
        return []

    # One context for the whole line, with every match any rule made on it
    # masked. Offsets are into the UTF-8 bytes Tyran scanned.
    # A rule with `mask = "line"` matches a marker in front of the secret,
    # such as a private key's BEGIN line, so everything after it is masked.
    context = redact_line(
        data,
        [
            (match.start, len(data) if match.rule.meta.get("mask") == "line" else match.end)
            for match in matches
        ],
    )[:200]

    for match in matches:
        meta = match.rule.meta
        importance = meta.get("importance", "high").lower()
        value = data[match.start : match.end].decode("utf-8", errors="replace")
        findings.append(
            {
                "file": file_name,
                "line": line_number,
                "column": column_of(match.start),
                # The surrounding code with every match on the line
                # masked, so verbose output shows what the line is doing
                # without copying any credential into the log.
                "context": context,
                "rule": match.rule.name,
                "provider": meta.get("provider", "generic"),
                "kind": meta.get("kind", "secret"),
                # The "$" is how reports have always named patterns, and
                # finding ids are built from it.
                "pattern": "$" + match.pattern,
                "description": meta.get("description", match.rule.name),
                "importance": importance,
                "match": redact(value),
                "match_length": len(value),
                "severity": severity_of(importance),
                "identifiers": [],
                "ignored_by": "",
            }
        )

    return apply_allowlist(findings)


def apply_allowlist(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Downgrade every finding on a line an allowlist rule claimed.

    The allowlist findings themselves are not returned - on their own they say
    nothing. What is worth reporting is the detection they excused.
    """
    allowlisted = [f for f in findings if f["severity"] == "ignored"]
    if not allowlisted:
        return findings

    excuse = ", ".join(sorted({f"{f['rule']} ({f['pattern']})" for f in allowlisted}))
    suppressed = []
    for finding in findings:
        if finding["severity"] == "ignored":
            continue
        finding["severity"] = "ignored"
        finding["ignored_by"] = excuse
        suppressed.append(finding)
    return suppressed


def scan_file(rules: Ruleset, file_name: str, data: bytes) -> List[Dict[str, Any]]:
    """
    Match a whole file, then describe each line that had a hit.

    One pass over the file, with every pattern at once, finds which lines are
    worth a closer look; each of those is then matched on its own by
    scan_line, which decides what is reported. The file-level pass applies no
    exclusions, so it can only see more than the line-level one, never less,
    and nothing is lost by skipping the other lines.

    Each finding then gets the identifiers that say whose credential it is,
    read from the match, the document it sits in and the lines around it.
    """
    spans = rules.find_spans(data)
    if not spans:
        return []

    # Byte offset at which each line starts, to place Tyran's byte offsets.
    starts = [0]
    position = data.find(b"\n")
    while position != -1:
        starts.append(position + 1)
        position = data.find(b"\n", position + 1)
    ends = starts[1:] + [len(data) + 1]

    # Every line a match touches: `\s` in a pattern can cross a newline.
    candidates = sorted(
        {
            line
            for start, end in spans
            for line in range(
                bisect.bisect_right(starts, start) - 1,
                bisect.bisect_right(starts, max(start, end - 1)),
            )
        }
    )

    lines = [
        data[start : end - 1].decode("utf-8", errors="replace").rstrip("\r")
        for start, end in zip(starts, ends)
    ]

    findings: List[Dict[str, Any]] = []
    for index in candidates:
        line = lines[index]
        for finding in scan_line(rules, file_name, index + 1, line):
            start = finding["column"] - 1
            value = line[start : start + finding["match_length"]]
            finding["identifiers"] = identifiers.extract(
                finding["pattern"], value, lines, index, start
            )
            findings.append(finding)
    return findings


def format_finding(finding: Dict[str, Any], verbose: bool, use_color: bool) -> str:
    """
    Render one finding as a headline plus an indented explanation of what
    matched and why it was reported.
    """
    dim, reset = "\033[0;90m", "\033[0m"
    if finding["severity"] == "error":
        label, label_color, desc_color = "FAIL", "\033[0;31m", "\033[0;33m"
    elif finding["severity"] == "warning":
        label, label_color, desc_color = "WARN", "\033[0;34m", "\033[0;35m"
    else:
        label, label_color, desc_color = "SKIP", dim, dim

    if not use_color:
        label_color = desc_color = dim = reset = ""

    location = f"{finding['file']}:{finding['line']}:{finding['column']}"
    lines = [
        f"{label_color}{label}{reset} {desc_color}{finding['description']:40}{reset} {location}"
    ]

    detail = (
        f"rule {finding['rule']}"
        + f" | {finding['provider']} {finding['kind']}"
        + f" | pattern {finding['pattern']}"
        + f" | importance {finding['importance']}"
    )
    lines.append(f"     {dim}{detail}{reset}")

    if finding["ignored_by"]:
        lines.append(f"     {dim}ignored by {finding['ignored_by']}{reset}")

    if finding["match"]:
        lines.append(
            f"     {dim}matched {finding['match']} "
            f"({finding['match_length']} chars, redacted){reset}"
        )

    if verbose and finding["context"] and finding["context"] != finding["match"]:
        lines.append(f"     {dim}context {finding['context']}{reset}")

    # Identifiers are not secrets, but they are only listed when asked for:
    # the JSON report carries them for anything that matches on them.
    if verbose:
        for identifier in finding.get("identifiers", []):
            lines.append(
                f"     {dim}identifies {identifier['type']} {identifier['value']}"
                f" ({identifier['source']}){reset}"
            )

    return "\n".join(lines)


def _escape_data(value: str) -> str:
    """Escape the message part of a workflow command."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value: str) -> str:
    """
    Escape a property value of a workflow command. Properties are separated
    by commas and ended by `::`, so a comma or colon in a file name or title
    would otherwise cut the value short or break the command.
    """
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def emit_github_annotation(finding: Dict[str, Any]) -> None:
    """
    Emit a workflow command so the finding is attached to the offending line
    in the GitHub UI instead of being buried in the job log.
    """
    message = f"{finding['description']} - rule {finding['rule']}, pattern {finding['pattern']}" + (
        f", matched {finding['match']} ({finding['match_length']} chars, redacted)"
        if finding["match"]
        else ""
    )
    properties = ",".join(
        [
            f"file={_escape_property(finding['file'])}",
            f"line={finding['line']}",
            f"col={finding['column']}",
            f"title={_escape_property('Optyk Fides: ' + finding['description'])}",
        ]
    )
    print(f"::{finding['severity']} {properties}::{_escape_data(message)}")


def write_summary(
    findings: List[Dict[str, Any]],
    files_scanned: int,
    files_skipped: int,
    use_color: bool,
) -> None:
    """Tell the reader what was scanned and what came back, without counting."""
    bold, reset = ("\033[1m", "\033[0m") if use_color else ("", "")

    failures = [f for f in findings if f["severity"] == "error"]
    warnings = [f for f in findings if f["severity"] == "warning"]
    ignored = [f for f in findings if f["severity"] == "ignored"]

    print()
    print(f"{bold}Scan summary{reset}")
    print(f"  files scanned  {files_scanned}")
    print(f"  files skipped  {files_skipped}")
    print(f"  findings       {len(failures)} failing, {len(warnings)} warning")

    if ignored:
        # Always reported, even without --verbose: a clean scan that made a
        # judgement call should say so rather than look like it found nothing.
        rules_used = ", ".join(sorted({f["ignored_by"] for f in ignored}))
        print(f"  ignored        {len(ignored)} known public ({rules_used})")

    if failures:
        print(f"  files affected {len({f['file'] for f in failures})}")
        print()
        print(f"{bold}Findings by type{reset}")
        counts = Counter((f["description"], f["rule"]) for f in failures)
        for (description, rule), count in counts.most_common():
            print(f"  {count:>4}  {description} ({rule})")


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description="Optyk Fides - secret scanning for code repositories",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                    # Scan current directory
  %(prog)s --path /src        # Scan specific path
  %(prog)s --verbose          # Verbose output
  %(prog)s --json report.json # Write findings as JSON
        """,
    )

    parser.add_argument("--path", default=".", help="Path to scan (default: current directory)")

    parser.add_argument(
        "--rules-file",
        help="Local TOML rules file (default: the rules shipped with this copy of Optyk Fides)",
    )

    parser.add_argument(
        "--rules-url",
        help="Download TOML rules from this URL instead, such as " + RULE_URL.replace("%", "%%"),
    )

    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")

    parser.add_argument(
        "--timeout", type=int, default=30, help="Timeout for rule download (default: 30 seconds)"
    )

    parser.add_argument("--no-color", action="store_true", help="Disable colored output")

    parser.add_argument("--json", help="Write the scan report to this file as JSON")

    parser.add_argument(
        "--records",
        help="Write the report as table rows (JSON Lines, columns in record-schema.json)",
    )

    parser.add_argument(
        "--no-annotations",
        action="store_true",
        help="Do not emit GitHub Actions annotations when running in a workflow",
    )

    return parser.parse_args()


def read_rules_source(args: argparse.Namespace) -> Tuple[str, str]:
    """
    Return the rules' source and where it came from: --rules-file if given,
    else --rules-url if given, else the ruleset shipped beside this script.

    A rules file that was named but cannot be found is an error. Falling back
    to another ruleset would scan with rules nobody asked for.
    """
    if args.rules_file and args.rules_url:
        print("Give --rules-file or --rules-url, not both")
        sys.exit(1)

    if args.rules_url:
        source = download_file(args.rules_url, args.timeout)
        if source is None:
            print(f"Failed to download rule file from: {args.rules_url}")
            sys.exit(1)
        return source, args.rules_url

    rules_file = args.rules_file or BUNDLED_RULES
    if not os.path.isfile(rules_file):
        print(f"Rules file not found: {rules_file}")
        sys.exit(1)
    try:
        with open(rules_file, encoding="utf-8") as handle:
            return handle.read(), rules_file
    except OSError as e:
        print(f"Error reading rules file {rules_file}: {e}")
        sys.exit(1)


def compile_rules(source: str, origin: str) -> Ruleset:
    try:
        return Ruleset(source)
    except RulesError as e:
        print(f"Error in the rules from {origin}: {e}")
        sys.exit(1)


def load_rules(args: argparse.Namespace) -> Ruleset:
    """Read and compile the rules (see read_rules_source)."""
    return compile_rules(*read_rules_source(args))


def main():
    """Main execution function"""
    args = parse_arguments()

    rules_source, rules_origin = read_rules_source(args)
    rules = compile_rules(rules_source, rules_origin)
    if args.verbose:
        print(f"Rules from: {rules_origin}")

    scan_path = os.path.abspath(args.path)
    if not os.path.exists(scan_path):
        print(f"Scan path does not exist: {scan_path}")
        sys.exit(1)

    if args.verbose:
        print(f"Scanning path: {scan_path}")

    use_color = not args.no_color
    annotate = not args.no_annotations and os.environ.get("GITHUB_ACTIONS", "").lower() == "true"

    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    files_skipped = 0

    for file_name in iter_files(scan_path):
        full_path = os.path.join(scan_path, file_name)

        # Skip binary files and common non-source files
        if _should_skip_file(file_name) or _is_binary_file(full_path):
            files_skipped += 1
            continue

        try:
            if os.path.getsize(full_path) > MAX_FILE_SIZE:
                files_skipped += 1
                if args.verbose:
                    print(f"Skipping {file_name}: larger than {MAX_FILE_SIZE} bytes")
                continue
            with open(full_path, "rb") as contents:
                data = contents.read()
        except OSError as e:
            files_skipped += 1
            if args.verbose:
                print(f"Warning: Could not read file {file_name}: {e}")
            continue

        files_scanned += 1
        for finding in scan_file(rules, file_name, data):
            findings.append(finding)
            # Warnings and allowlisted findings are counted in the summary but
            # only listed when asked for - they are numerous and would drown
            # the failures.
            if finding["severity"] != "error" and not args.verbose:
                continue
            print(format_finding(finding, args.verbose, use_color))
            # An allowlisted finding is not something to draw a reviewer's eye
            # to in the diff.
            if annotate and finding["severity"] != "ignored":
                emit_github_annotation(finding)

    write_summary(findings, files_scanned, files_skipped, use_color)

    if args.json or args.records:
        metadata = reporting.scan_metadata(scan_path, reporting.ruleset_fingerprint(rules_source))
        scan_report = reporting.build_report(metadata, findings, files_scanned, files_skipped)
        if args.json:
            try:
                with open(args.json, "w", encoding="utf-8") as handle:
                    json.dump(scan_report, handle, indent=2)
            except OSError as e:
                print(f"Error writing JSON report to {args.json}: {e}")
        if args.records:
            try:
                with open(args.records, "w", encoding="utf-8") as handle:
                    for row in reporting.to_records(scan_report):
                        handle.write(json.dumps(row) + "\n")
            except OSError as e:
                print(f"Error writing records to {args.records}: {e}")

    failures = [f for f in findings if f["severity"] == "error"]
    if failures:
        print()
        print("Secrets Found")
        fail_on_secrets = os.environ.get("FIDES_FAIL_ON_SECRETS", "true").lower() != "false"
        if fail_on_secrets:
            sys.exit(1)
        print("FIDES_FAIL_ON_SECRETS is false - not failing the run")
        return

    print()
    print("No Secrets Found")


if __name__ == "__main__":
    main()
