import ast
import unittest
from pathlib import Path
from unittest.mock import patch

import security_gate


ROOT = Path(__file__).resolve().parents[1]


class ApiAuthenticationGuardTests(unittest.TestCase):
    def test_every_private_api_route_has_an_auth_guard(self):
        source = (ROOT / "main.py").read_text(encoding="utf-8")
        module = ast.parse(source)
        checked = 0

        for node in module.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            route_paths = []
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call):
                    continue
                func = decorator.func
                if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name) or func.value.id != "app":
                    continue
                if func.attr not in {"get", "post", "put", "patch", "delete"}:
                    continue
                if decorator.args and isinstance(decorator.args[0], ast.Constant):
                    route_paths.append(decorator.args[0].value)

            for route in route_paths:
                if not isinstance(route, str) or not route.startswith("/api/"):
                    continue
                checked += 1
                args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
                arg_names = {arg.arg for arg in args}
                body_calls = set()
                for child in ast.walk(node):
                    if not isinstance(child, ast.Call):
                        continue
                    if isinstance(child.func, ast.Name):
                        body_calls.add(child.func.id)
                    elif isinstance(child.func, ast.Attribute):
                        body_calls.add(child.func.attr)
                self.assertIn(
                    "authorization",
                    arg_names,
                    f"{route} must receive the Authorization header",
                )
                self.assertTrue(
                    {"require_hub_auth", "verify_token"} & body_calls,
                    f"{route} must validate authentication before accessing private data",
                )

        self.assertGreater(checked, 0, "No private API routes were checked")

    def test_missing_server_token_fails_closed(self):
        with patch.object(security_gate, "AUTH_TOKEN", None), patch.dict("os.environ", {}, clear=True):
            self.assertFalse(security_gate.verify_token(None))
            self.assertFalse(security_gate.verify_token("Bearer anything"))

    def test_bearer_prefix_is_supported(self):
        with patch.object(security_gate, "AUTH_TOKEN", "test-secret"):
            self.assertTrue(security_gate.verify_token("Bearer test-secret"))
            self.assertFalse(security_gate.verify_token("Bearer wrong-secret"))


if __name__ == "__main__":
    unittest.main()
