import ast
import base64
import binascii
import codecs
import io
import os
import random
import secrets
import textwrap
import time
import traceback
import marshal
import zlib
from typing import Any, Dict, List, Tuple

from flask import Flask, render_template, request, send_file, jsonify


APP_TITLE = "الذئب الأبيض @j49_c"
MIN_LAYERS = 10
MAX_LAYERS = 200


def _random_identifier(prefix: str = "__wolf") -> str:
    return f"{prefix}_{binascii.b2a_hex(os.urandom(5)).decode()}"


class StringEncryptor(ast.NodeTransformer):
    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str) and node.value:
            return self._encrypt(node.value)
        return node

    def _encrypt(self, value: str) -> ast.AST:
        key = random.randint(1, 255)
        scrambled = [ord(char) ^ key for char in value]
        iter_name = _random_identifier("__item")
        key_node = ast.Constant(value=key)
        elements = [ast.Constant(value=num) for num in scrambled]
        comp = ast.GeneratorExp(
            elt=ast.Call(
                func=ast.Name(id="chr", ctx=ast.Load()),
                args=[
                    ast.BinOp(
                        left=ast.Name(id=iter_name, ctx=ast.Load()),
                        op=ast.BitXor(),
                        right=key_node,
                    )
                ],
                keywords=[],
            ),
            generators=[
                ast.comprehension(
                    target=ast.Name(id=iter_name, ctx=ast.Store()),
                    iter=ast.List(elts=elements, ctx=ast.Load()),
                    ifs=[],
                    is_async=0,
                )
            ],
        )
        return ast.Call(
            func=ast.Attribute(
                value=ast.Constant(value=""),
                attr="join",
                ctx=ast.Load(),
            ),
            args=[comp],
            keywords=[],
        )


def inject_junk_functions(tree: ast.Module, minimum: int = 3, maximum: int = 7) -> None:
    junk_count = random.randint(minimum, maximum)
    for _ in range(junk_count):
        func_name = _random_identifier("__howl")
        seed_name = _random_identifier("__seed")
        loop_iter = _random_identifier("__loop")
        collection = _random_identifier("__pack")
        noise = random.randint(3, 8)
        random_ops = [
            ast.Assign(
                targets=[ast.Name(id=seed_name, ctx=ast.Store())],
                value=ast.Constant(value=random.randint(1000, 999999)),
            ),
            ast.Assign(
                targets=[ast.Name(id=collection, ctx=ast.Store())],
                value=ast.List(
                    elts=[
                        ast.BinOp(
                            left=ast.Constant(value=random.randint(2, 17)),
                            op=ast.BitXor(),
                            right=ast.Constant(value=random.randint(18, 33)),
                        )
                        for _ in range(random.randint(4, 7))
                    ],
                    ctx=ast.Load(),
                ),
            ),
            ast.For(
                target=ast.Name(id=loop_iter, ctx=ast.Store()),
                iter=ast.Call(
                    func=ast.Name(id="range", ctx=ast.Load()),
                    args=[ast.Constant(value=noise)],
                    keywords=[],
                ),
                body=[
                    ast.AugAssign(
                        target=ast.Name(id=seed_name, ctx=ast.Store()),
                        op=ast.BitXor(),
                        value=ast.BinOp(
                            left=ast.Name(id=loop_iter, ctx=ast.Load()),
                            op=ast.Mult(),
                            right=ast.Constant(value=random.randint(7, 29)),
                        ),
                    )
                ],
                orelse=[],
            ),
            ast.Return(
                value=ast.Call(
                    func=ast.Name(id="sum", ctx=ast.Load()),
                    args=[
                        ast.ListComp(
                            elt=ast.BinOp(
                                left=ast.Name(id=seed_name, ctx=ast.Load()),
                                op=ast.BitXor(),
                                right=ast.Name(id=loop_iter, ctx=ast.Load()),
                            ),
                            generators=[
                                ast.comprehension(
                                    target=ast.Name(id=loop_iter, ctx=ast.Store()),
                                    iter=ast.Name(id=collection, ctx=ast.Load()),
                                    ifs=[],
                                    is_async=0,
                                )
                            ],
                        )
                    ],
                    keywords=[],
                )
            ),
        ]
        func_def = ast.FunctionDef(
            name=func_name,
            args=ast.arguments(
                posonlyargs=[],
                args=[],
                kwonlyargs=[],
                kw_defaults=[],
                defaults=[],
                vararg=None,
                kwarg=None,
            ),
            body=random_ops,
            decorator_list=[],
            returns=None,
            type_comment=None,
        )
        tree.body.insert(random.randint(0, len(tree.body)), func_def)


def apply_control_flow(tree: ast.Module) -> str:
    imports: List[ast.stmt] = []
    statements: List[ast.stmt] = []
    for statement in tree.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            imports.append(statement)
        else:
            statements.append(statement)

    import_code = "\n".join(
        ast.unparse(ast.Module(body=[stmt], type_ignores=[])) for stmt in imports
    )
    dispatch_name = _random_identifier("__dispatch")
    controller_name = _random_identifier("__controller")
    globals_name = _random_identifier("__globals")
    state_name = _random_identifier("__state")
    final_state = _random_identifier("__final")

    state_ids: List[str] = [binascii.hexlify(os.urandom(4)).decode() for _ in statements]
    state_ids.append(final_state)

    block_sources: List[str] = []
    block_names: List[str] = []

    for index, statement in enumerate(statements):
        block_name = _random_identifier("__block")
        block_names.append(block_name)
        try:
            rendered = ast.unparse(ast.Module(body=[statement], type_ignores=[]))
        except Exception:
            rendered = "pass"
        block_body = textwrap.dedent(rendered)
        if not block_body.strip():
            block_body = "pass"
        next_state = state_ids[index + 1]
        block_sources.append(
            textwrap.indent(
                textwrap.dedent(
                    f"""
def {block_name}():
    nonlocal {state_name}
    exec({block_body!r}, {globals_name}, {globals_name})
    {state_name} = {next_state!r}
    return {state_name}
"""
                ),
                "    ",
            )
        )

    dispatch_entries = ", ".join(
        f"{state!r}: {name}" for state, name in zip(state_ids, block_names)
    )

    controller_source = textwrap.dedent(
        f"""
def {controller_name}({globals_name}):
    {state_name} = {state_ids[0]!r}
{"".join(block_sources) if block_sources else "    return None"}
    {dispatch_name} = {{{dispatch_entries}}}
    while {state_name} != {final_state!r}:
        handler = {dispatch_name}.get({state_name})
        if handler is None:
            break
        {state_name} = handler()
"""
    )

    invoke_source = f"{controller_name}(globals())"
    return "\n\n".join(
        segment
        for segment in [f"# {APP_TITLE}", import_code, controller_source, invoke_source]
        if segment.strip()
    )


class LayeredEncoder:
    def __init__(self, layers: int) -> None:
        self.layers = max(MIN_LAYERS, min(MAX_LAYERS, layers))
        self.steps: List[Dict[str, Any]] = []

    def encode(self, source: str) -> Tuple[str, List[Dict[str, Any]]]:
        code_obj = compile(source, "<wolf>", "exec")
        data = marshal.dumps(code_obj)
        self.steps.append({"op": "marshal"})
        pending = {"xor", "zlib", "base64", "rot13", "reverse", "escape"}
        data_is_str = False

        for index in range(self.layers):
            if data_is_str:
                options = ["reverse", "rot13"]
            else:
                options = ["xor", "zlib", "base64", "reverse", "rot13"]
                if "escape" in pending and (index >= self.layers - 2 or random.random() > 0.7):
                    options.append("escape")

            forced = [op for op in options if op in pending] or options
            op = random.choice(forced)

            if op == "xor":
                key = random.randint(1, 255)
                data = bytes(b ^ key for b in data)
                self.steps.append({"op": "xor", "key": key})
            elif op == "zlib":
                level = random.choice([6, 9])
                data = zlib.compress(data, level)
                self.steps.append({"op": "zlib", "level": level})
            elif op == "base64":
                data = base64.b64encode(data)
                self.steps.append({"op": "base64"})
            elif op == "reverse":
                if data_is_str:
                    data = data[::-1]
                    self.steps.append({"op": "reverse", "mode": "str"})
                else:
                    data = data[::-1]
                    self.steps.append({"op": "reverse", "mode": "bytes"})
            elif op == "rot13":
                if data_is_str:
                    data = codecs.decode(data, "rot_13")
                    self.steps.append({"op": "rot13", "mode": "str"})
                else:
                    as_str = data.decode("latin1")
                    rotated = codecs.decode(as_str, "rot_13")
                    data = rotated.encode("latin1")
                    self.steps.append({"op": "rot13", "mode": "bytes"})
            elif op == "escape":
                data = "".join("\\x{:02x}".format(byte) for byte in data)
                data_is_str = True
                self.steps.append({"op": "escape"})

            pending.discard(op)

        if not data_is_str:
            data = "".join("\\x{:02x}".format(byte) for byte in data)
            data_is_str = True
            self.steps.append({"op": "escape"})

        steps_reversed = list(reversed(self.steps))
        return data, steps_reversed


class ObfuscationEngine:
    def __init__(self, layers: int, enable_junk: bool, enable_flow: bool, enable_strings: bool):
        self.layers = layers
        self.enable_junk = enable_junk
        self.enable_flow = enable_flow
        self.enable_strings = enable_strings

    def transform_source(self, source: str) -> str:
        tree = ast.parse(source)
        if self.enable_strings:
            tree = StringEncryptor().visit(tree)
            ast.fix_missing_locations(tree)

        if self.enable_junk:
            inject_junk_functions(tree)
            ast.fix_missing_locations(tree)

        if self.enable_flow:
            return apply_control_flow(tree)

        return ast.unparse(tree)

    def obfuscate(self, source: str) -> str:
        transformed = self.transform_source(source)
        encoder = LayeredEncoder(self.layers)
        encoded_payload, steps = encoder.encode(transformed)
        anti_debug_name = _random_identifier("__anti_debug")
        decode_name = _random_identifier("__decode")
        payload_name = _random_identifier("__payload")
        step_name = _random_identifier("__steps")
        data_name = _random_identifier("__data")
        exec_name = _random_identifier("__exec")
        header_comment = f"# Obfuscated by {APP_TITLE}"

        decode_logic = textwrap.dedent(
            f"""
import sys, marshal, zlib, base64, codecs, binascii, random

def {anti_debug_name}():
    tracker = sys.gettrace()
    if tracker is not None:
        raise SystemExit("{APP_TITLE} refuses debugging.")
    for frame in sys._current_frames().values():
        name = frame.f_code.co_filename.lower()
        if "pydevd" in name or "pdb" in name or "debug" in name:
            raise SystemExit("{APP_TITLE} denies tracing.")

def {decode_name}({data_name}, {step_name}):
    {exec_name} = {data_name}
    for step in {step_name}:
        op = step.get("op")
        if op == "reverse":
            mode = step.get("mode")
            if isinstance({exec_name}, (bytes, bytearray)) and mode == "bytes":
                {exec_name} = {exec_name}[::-1]
            else:
                {exec_name} = {exec_name}[::-1]
        elif op == "rot13":
            mode = step.get("mode")
            if isinstance({exec_name}, (bytes, bytearray)) and mode == "bytes":
                tmp = {exec_name}.decode("latin1")
                tmp = codecs.decode(tmp, "rot_13")
                {exec_name} = tmp.encode("latin1")
            else:
                {exec_name} = codecs.decode({exec_name}, "rot_13")
        elif op == "xor":
            key = step.get("key", 0)
            if isinstance({exec_name}, (bytes, bytearray)):
                {exec_name} = bytes((b ^ key) for b in {exec_name})
            else:
                {exec_name} = "".join(chr(ord(ch) ^ key) for ch in {exec_name})
        elif op == "zlib":
            {exec_name} = zlib.decompress({exec_name})
        elif op == "base64":
            {exec_name} = base64.b64decode({exec_name})
        elif op == "escape":
            {exec_name} = codecs.decode({exec_name}, "unicode_escape").encode("latin1")
        elif op == "marshal":
            {exec_name} = marshal.loads({exec_name})
    return {exec_name}

{anti_debug_name}()
{payload_name} = {encoded_payload!r}
{step_name} = {steps!r}

result = {decode_name}({payload_name}, {step_name})

if isinstance(result, (bytes, bytearray)):
    exec(result.decode("utf-8"), globals(), globals())
elif isinstance(result, str):
    exec(result, globals(), globals())
else:
    exec(result, globals(), globals())
"""
        )

        return "\n".join([header_comment, decode_logic])


def build_app() -> Flask:
    app = Flask(__name__)

    @app.route("/", methods=["GET"])
    def index() -> Any:
        return render_template(
            "index.html",
            title=APP_TITLE,
            min_layers=MIN_LAYERS,
            max_layers=MAX_LAYERS,
        )

    @app.route("/obfuscate", methods=["POST"])
    def obfuscate_route() -> Any:
        uploaded = request.files.get("source")
        if not uploaded or uploaded.filename == "":
            return jsonify({"error": "ملف بايثون مطلوب"}), 400

        try:
            code = uploaded.read().decode("utf-8")
        except Exception:
            return jsonify({"error": "لا يمكن قراءة الملف. تأكد من أنه UTF-8"}), 400

        try:
            layer_count = int(request.form.get("layers", str(MIN_LAYERS)))
        except ValueError:
            layer_count = MIN_LAYERS

        layer_count = max(MIN_LAYERS, min(MAX_LAYERS, layer_count))

        enable_junk = request.form.get("junk", "on") == "on"
        enable_flow = request.form.get("flow", "on") == "on"
        enable_strings = request.form.get("strings", "on") == "on"

        engine = ObfuscationEngine(
            layers=layer_count,
            enable_junk=enable_junk,
            enable_flow=enable_flow,
            enable_strings=enable_strings,
        )

        try:
            obfuscated_code = engine.obfuscate(code)
        except Exception as exc:
            trace = traceback.format_exc()
            return jsonify(
                {"error": f"فشل التشويش: {exc}", "trace": trace}
            ), 500

        timestamp = int(time.time())
        token = secrets.token_hex(4)
        filename = f"wolf_obf_{timestamp}_{token}.py"
        buffer = io.BytesIO(obfuscated_code.encode("utf-8"))
        buffer.seek(0)
        return send_file(
            buffer,
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=filename,
        )

    return app


app = build_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
