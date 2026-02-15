# Parsers package
from app.parsers.evtx_parser import EVTXParser
from app.parsers.syslog_parser import SyslogParser
from app.parsers.json_parser import JSONParser
from app.parsers.base_parser import BaseParser


def get_parser(file_path: str, log_format: str = "auto") -> BaseParser:
    """Factory: auto-detect and return appropriate parser for a log file."""
    parsers = [EVTXParser(file_path), SyslogParser(file_path), JSONParser(file_path)]

    if log_format != "auto":
        format_map = {
            "evtx": EVTXParser,
            "syslog": SyslogParser,
            "json": JSONParser,
        }
        parser_cls = format_map.get(log_format)
        if parser_cls:
            return parser_cls(file_path)

    for parser in parsers:
        if parser.detect_format():
            return parser

    # Default to JSON parser
    return JSONParser(file_path)
