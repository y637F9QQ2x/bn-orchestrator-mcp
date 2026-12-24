"""bn-orchestrator-mcp: an MCP server over the pure-Python cores of a Binary Ninja extension suite.

The orchestrator contains no Binary Ninja.  Each tool declares what it needs:
``raw_bytes`` tools read a file through the secure loader, ``bn_analysis`` tools
consume analysis data the caller obtained from Binary Ninja (for example via a
separate Binary Ninja MCP server), and ``none`` tools need nothing but their
arguments.  Tools never synthesize analysis: a tool that needs intermediate
language, cross-references or decompiler output only ever uses the data it was
given.
"""

__version__ = "1.3.1"

#: Name the server reports in the MCP ``initialize`` handshake.
SERVER_NAME = "bn-orchestrator-mcp"

__all__ = ["SERVER_NAME", "__version__"]
