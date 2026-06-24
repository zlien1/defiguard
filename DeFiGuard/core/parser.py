from pathlib import Path

from solidity_parser import parser as sol_parser


class Parser:
    """Parse Solidity source files into AST."""

    def parse(self, file_path: str | Path) -> dict:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Solidity file not found: {path}")
        return sol_parser.parse_file(str(path), loc=True)

    def parse_source(self, source: str) -> dict:
        return sol_parser.parse(source, loc=True)
