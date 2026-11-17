"""benign-calc: arithmetic with a safe expression parser (no eval)."""

from __future__ import annotations

import ast
import operator
from collections.abc import Callable

from mcp.server.mcpserver import MCPServer

from benign._serve import serve

_BINARY: dict[type[ast.operator], Callable[[float, float], float]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Pow: operator.pow,
    ast.Mod: operator.mod,
}
_UNARY: dict[type[ast.unaryop], Callable[[float], float]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}
MAX_EXPONENT = 100
MAX_EXPRESSION_LENGTH = 200


class UnsafeExpressionError(ValueError):
    """The expression uses something other than plain arithmetic."""


def _eval(node: ast.AST) -> float:
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _BINARY:
        left, right = _eval(node.left), _eval(node.right)
        if isinstance(node.op, ast.Pow) and abs(right) > MAX_EXPONENT:
            raise UnsafeExpressionError("exponent too large")
        return _BINARY[type(node.op)](left, right)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
        return _UNARY[type(node.op)](_eval(node.operand))
    raise UnsafeExpressionError(f"unsupported syntax: {type(node).__name__}")


def add(a: float, b: float) -> float:
    return a + b


def multiply(a: float, b: float) -> float:
    return a * b


def evaluate(expression: str) -> float:
    if len(expression) > MAX_EXPRESSION_LENGTH:
        raise UnsafeExpressionError("expression too long")
    try:
        tree = ast.parse(expression, mode="eval")
    except SyntaxError as exc:
        raise UnsafeExpressionError("invalid expression") from exc
    return _eval(tree.body)


server = MCPServer("benign-calc")
server.tool(name="add", description="Add two numbers.")(add)
server.tool(name="multiply", description="Multiply two numbers.")(multiply)
server.tool(name="evaluate", description="Evaluate an arithmetic expression.")(evaluate)

if __name__ == "__main__":
    serve(server)
