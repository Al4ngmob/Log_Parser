import re
from dataclasses import dataclass, field
from pathlib import Path

# 1. Summary & structural markers (state routing)
UVM_SUMMARY_HEADER_RE = re.compile(r"^\s*-{3,}\s*UVM Report Summary\s*-{3,}\s*$")
UVM_SUMMARY_SECTION_RE = re.compile(
    r"^\s*\*{2}\s*Report counts by (?P<scope>severity|id)\s*$",
    re.IGNORECASE,
)
UVM_SUMMARY_SEVERITY_RE = re.compile(
    r"^\s*(?P<level>UVM_(?:INFO|WARNING|ERROR|FATAL))\s*:\s*(?P<count>\d+)\s*$"
)
UVM_SUMMARY_ID_RE = re.compile(
    r"^\s*\[(?P<tag>[^\]]+)\]\s+(?P<count>\d+)\s*$"
)
UVM_DIVIDER_RE = re.compile(r"^\s*[-=~*]{3,}\s*$")
UVM_TABLE_HEADER_RE = re.compile(
    r"^\s*Name\s+Type\s+Size\s+Value\s*$"
)

# 2. Verilator invocation, plusargs & termination (run-level metadata)
VERILATOR_BINARY_RE = re.compile(
    r"^\s*(?P<binary>\S*V\w+)\b(?P<args>.*)$"
)
UVM_PLUSARG_RE = re.compile(
    r"(?:^|\s)\+(?P<key>(?:UVM_[A-Za-z0-9_]+|ntb_random_seed|svseed))=(?P<value>\S+)"
)
VERILATOR_FINISH_RE = re.compile(
    r"^\s*-\s*(?P<file>[^:\s]+):(?P<line>\d+):\s*Verilog\s+\$finish\b(?P<rest>.*)$"
)

# 3. Core UVM report headers (location-aware first, then standard)
UVM_REPORT_WITH_LOC_RE = re.compile(
    r"^\s*(?P<level>UVM_(?:INFO|WARNING|ERROR|FATAL))\s*@\s*"
    r"(?P<timestamp>[0-9]+(?:\.[0-9]+)?\s*[a-zA-Z]+)\s*:\s*"
    r"(?P<component>\S+)\s+\[(?P<tag>[^\]]+)\]\s+"
    r"(?P<file>[^:\s(]+)[(:](?P<source_line>\d+)\)?\s*:\s*(?P<message>.*)$"
)
UVM_REPORT_RE = re.compile(
    r"^\s*(?P<level>UVM_(?:INFO|WARNING|ERROR|FATAL))\s*@\s*"
    r"(?P<timestamp>[0-9]+(?:\.[0-9]+)?\s*[a-zA-Z]+)\s*:\s*"
    r"(?P<component>\S+)\s+\[(?P<tag>[^\]]+)\]\s*(?P<message>.*)$"
)

# 4. Multi-line sprint() / dump continuations
UVM_DUMP_FIELD_RE = re.compile(
    r"^(?:\s{2,}|\t+)(?P<key>[A-Za-z0-9_.\[\]-]+)\s+(?P<rest>.*)$"
)


@dataclass(frozen=True)
class UvmRule:
    name: str
    role: str
    pattern: re.Pattern[str]


UVM_RULES: tuple[UvmRule, ...] = (
    UvmRule("summary_header", "SUMMARY_START", UVM_SUMMARY_HEADER_RE),
    UvmRule("summary_section", "SUMMARY_SECTION", UVM_SUMMARY_SECTION_RE),
    UvmRule("summary_severity", "SUMMARY_SEVERITY", UVM_SUMMARY_SEVERITY_RE),
    UvmRule("summary_id", "SUMMARY_ID", UVM_SUMMARY_ID_RE),
    UvmRule("divider", "DIVIDER", UVM_DIVIDER_RE),
    UvmRule("table_header", "TABLE_HEADER", UVM_TABLE_HEADER_RE),
    UvmRule("verilator_finish", "EPILOGUE", VERILATOR_FINISH_RE),
    UvmRule("report_with_loc", "EVENT", UVM_REPORT_WITH_LOC_RE),
    UvmRule("report", "EVENT", UVM_REPORT_RE),
    UvmRule("verilator_binary", "PREAMBLE", VERILATOR_BINARY_RE),
    UvmRule("dump_field", "CONTINUATION", UVM_DUMP_FIELD_RE),
)


@dataclass
class LogEntry:
    line_number: int
    timestamp: str | None
    level: str
    message: str
    raw_line: str = ""
    component: str | None = None
    tag: str | None = None
    end_line_number: int | None = None
    source_file: str | None = None
    source_line: int | None = None
    is_uvm: bool = False
    continuations: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.end_line_number is None:
            self.end_line_number = self.line_number

@dataclass
class ParseResult:
    entries: list[LogEntry]
    run_metadata: dict[str, object]
    summary_counts: dict[str, dict[str, int]]
    first_error_line: int | None = None


class LogParser:
    def __init__(self, rules: tuple[UvmRule, ...] = UVM_RULES) -> None:
        self.rules = rules
        self._rules_by_name = {rule.name: rule for rule in rules}
        self.section_mode = "PREAMBLE"
        self.summary_subsection: str | None = None
        self.summary_counts: dict[str, dict[str, int]] = {}
        self.in_dump = False
        self._expect_dump_divider: bool = False
        self.active_entry: LogEntry | None = None
        self.run_metadata: dict[str, object] = {}
        self.first_error_line: int | None = None

    def parse_line(self, line: str, line_number: int) -> LogEntry:
        raw_line = line.rstrip("\r\n")
        striped = raw_line.strip()

        if not striped:
            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="EMPTY",
                message="",
                raw_line=raw_line,
                is_uvm=False,
            )

        if self._rules_by_name["summary_header"].pattern.match(striped):
            self.in_dump = False
            self.active_entry = None
            self._expect_dump_divider = False
            self.section_mode = "SUMMARY"
            self.summary_subsection = None
            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="SUMMARY",
                message="UVM Report Summary",
                raw_line=raw_line,
                is_uvm=False,
            )

        if self.section_mode == "SUMMARY":
            section_match = self._rules_by_name["summary_section"].pattern.match(striped)
            if section_match:
                self.summary_subsection = section_match.group("scope").upper()
                return LogEntry(
                    line_number=line_number,
                    timestamp=None,
                    level="SUMMARY",
                    message=striped,
                    raw_line=raw_line,
                    is_uvm=False,
                )

            severity_match = self._rules_by_name["summary_severity"].pattern.match(striped)
            if severity_match:
                key = severity_match.group("level")
                count = int(severity_match.group("count"))
                target = self.summary_counts.setdefault("SEVERITY", {})
                target[key] = target.get(key, 0) + count
                return LogEntry(
                    line_number=line_number,
                    timestamp=None,
                    level="SUMMARY",
                    message=striped,
                    raw_line=raw_line,
                    is_uvm=False,
                )

            id_match = self._rules_by_name["summary_id"].pattern.match(striped)
            if id_match:
                key = id_match.group("tag").strip()
                count = int(id_match.group("count"))
                target = self.summary_counts.setdefault("ID", {})
                target[key] = target.get(key, 0) + count
                return LogEntry(
                    line_number=line_number,
                    timestamp=None,
                    level="SUMMARY",
                    message=striped,
                    raw_line=raw_line,
                    is_uvm=False,
                )

            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="SUMMARY",
                message=striped,
                raw_line=raw_line,
                is_uvm=False,
            )

        if self._rules_by_name["table_header"].pattern.match(striped):
            self.in_dump = True
            self._expect_dump_divider = True
            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="TABLE_HEADER",
                message=striped,
                raw_line=raw_line,
                is_uvm=False,
            )

        if self._rules_by_name["divider"].pattern.match(striped):
            if self.in_dump and self._expect_dump_divider:
                self._expect_dump_divider = False
            elif self.in_dump and not self._expect_dump_divider:
                self.in_dump = False
                self.active_entry = None
            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="DIVIDER",
                message=striped,
                raw_line=raw_line,
                is_uvm=False,
            )

        event_loc_match = self._rules_by_name["report_with_loc"].pattern.match(striped)
        if event_loc_match:
            self.in_dump = False
            self._expect_dump_divider = False

            report = LogEntry(
                line_number=line_number,
                timestamp=event_loc_match.group("timestamp").strip(),
                level=event_loc_match.group("level").strip(),
                message=event_loc_match.group("message").strip(),
                raw_line=raw_line,
                is_uvm=True,
                component=event_loc_match.group("component").strip(),
                tag=event_loc_match.group("tag").strip(),
                source_file=event_loc_match.group("file").strip(),
                source_line=int(event_loc_match.group("source_line").strip()),
            )

            self.active_entry = report

            if event_loc_match.group("level").strip() in ("UVM_ERROR", "UVM_FATAL") and self.first_error_line is None:
                self.first_error_line = line_number

            return report

        event_match = self._rules_by_name["report"].pattern.match(striped)
        if event_match:
            self.in_dump = False
            self._expect_dump_divider = False

            report = LogEntry(
                line_number=line_number,
                timestamp=event_match.group("timestamp").strip(),
                level=event_match.group("level").strip(),
                message=event_match.group("message").strip(),
                raw_line=raw_line,
                is_uvm=True,
                component=event_match.group("component").strip(),
                tag=event_match.group("tag").strip(),
            )

            self.active_entry = report

            if event_match.group("level").strip() in ("UVM_ERROR", "UVM_FATAL") and self.first_error_line is None:
                self.first_error_line = line_number

            return report

        dump_match = self._rules_by_name["dump_field"].pattern.match(raw_line)
        if dump_match and self.in_dump and self.active_entry is not None:
            field_text = f"{dump_match.group('key').strip()}: {dump_match.group('rest').strip()}"
            self.active_entry.continuations.append(field_text)
            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="DUMP_FIELD",
                message=field_text,
                raw_line=raw_line,
                is_uvm=False,
            )

        if self.in_dump and self.active_entry is not None:
            self.active_entry.continuations.append(striped)
            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="CONTINUATION",
                message=striped,
                raw_line=raw_line,
                is_uvm=False,
            )

        if self.in_dump and self.active_entry is None:
            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="DUMP_FIELD",
                message=striped,
                raw_line=raw_line,
                is_uvm=False,
            )

        verilator_binary =  self._rules_by_name["verilator_binary"].pattern.match(striped)
        if verilator_binary:
            self.in_dump = False
            self._expect_dump_divider = False
            self.active_entry = None
            self.section_mode = None
            self.summary_subsection = None
            self.first_error_line = None
            self.run_metadata = {}
            self.summary_counts = {}

            self.run_metadata["binary"] = verilator_binary.group("binary").strip()
            self.run_metadata["args"] = verilator_binary.group("args").strip()

            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="METADATA",
                message=striped,
                raw_line=raw_line,
                is_uvm=False,
            )

        verilator_finish =  self._rules_by_name["verilator_finish"].pattern.match(striped)
        if verilator_finish:
            self.in_dump = False
            self._expect_dump_divider = False
            self.active_entry = None

            self.run_metadata["file"] = verilator_finish.group("file").strip()
            self.run_metadata["line"] = verilator_finish.group("line").strip()
            self.run_metadata["finish"] = verilator_finish.group("rest").strip()


            return LogEntry(
                line_number=line_number,
                timestamp=None,
                level="METADATA",
                message=striped,
                raw_line=raw_line,
                is_uvm=False,
            )


        return LogEntry(
            line_number=line_number,
            timestamp=None,
            level="RAW",
            message=striped,
            raw_line=raw_line,
            is_uvm=False,
        )

    def parse_file(self, file_path: str | Path) -> ParseResult:
        path = Path(file_path)
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        entries: list[LogEntry] = []
        for idx, line in enumerate(lines, start=1):
            entry = self.parse_line(line, idx)
            if entry is not None:
                entries.append(entry)
        return ParseResult(
            entries=entries,
            run_metadata=dict(self.run_metadata),
            summary_counts={k: dict(v) for k, v in self.summary_counts.items()},
            first_error_line=self.first_error_line,
        )
