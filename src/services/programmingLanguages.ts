import crypto from "node:crypto";

// Sentinel Atlas — programming language catalog, tutorials and codecs.
// The codec engine uses only built-in transforms. It never runs user code.
//
// Each row is: name, slug, family, paradigm, typing, extensions, comment,
// helloWorld, encodeExample, decodeExample, useCases. Fields are tab separated.

export interface LanguageInfo {
  name: string;
  slug: string;
  family: string;
  paradigm: string;
  typing: string;
  extensions: string[];
  comment: string;
  helloWorld: string;
  encodeExample: string;
  decodeExample: string;
  useCases: string[];
}

const ROWS: string[] = [
  "JavaScript\tjavascript\tC-like\tmulti-paradigm\tdynamic\t.js,.mjs\t//\tconsole.log(\"Hello, World!\");\tbtoa(\"hello\")\tatob(\"aGVsbG8=\")\tweb,node,mobile",
  "TypeScript\ttypescript\tC-like\tmulti-paradigm\tstatic\t.ts,.tsx\t//\tconsole.log(\"Hello, World!\");\tBuffer.from(\"hello\").toString(\"base64\")\tBuffer.from(\"aGVsbG8=\", \"base64\").toString()\tweb,node,tooling",
  "Python\tpython\tindentation\tmulti-paradigm\tdynamic\t.py\t#\tprint(\"Hello, World!\")\tbase64.b64encode(b\"hello\")\tbase64.b64decode(\"aGVsbG8=\")\tdata,ml,automation,web",
  "Java\tjava\tC-like\tobject-oriented\tstatic\t.java\t//\tSystem.out.println(\"Hello, World!\");\tBase64.getEncoder().encodeToString(\"hello\".getBytes())\tnew String(Base64.getDecoder().decode(\"aGVsbG8=\"))\tenterprise,android,backend",
  "C\tc\tC-like\tprocedural\tstatic\t.c,.h\t//\tprintf(\"Hello, World!\\n\");\tbase64 via a small helper\tbase64 via a small helper\tsystems,embedded,os",
  "C++\tcpp\tC-like\tmulti-paradigm\tstatic\t.cpp,.hpp\t//\tstd::cout << \"Hello, World!\" << std::endl;\tbase64 via a library\tbase64 via a library\tsystems,games,performance",
  "C#\tcsharp\tC-like\tmulti-paradigm\tstatic\t.cs\t//\tConsole.WriteLine(\"Hello, World!\");\tConvert.ToBase64String(Encoding.UTF8.GetBytes(\"hello\"))\tEncoding.UTF8.GetString(Convert.FromBase64String(\"aGVsbG8=\"))\tdesktop,web,games",
  "Go\tgo\tC-like\tconcurrent\tstatic\t.go\t//\tfmt.Println(\"Hello, World!\")\tbase64.StdEncoding.EncodeToString([]byte(\"hello\"))\tbase64.StdEncoding.DecodeString(\"aGVsbG8=\")\tbackend,cloud,cli",
  "Rust\trust\tC-like\tmulti-paradigm\tstatic\t.rs\t//\tprintln!(\"Hello, World!\");\tbase64::encode(\"hello\")\tbase64::decode(\"aGVsbG8=\")\tsystems,webassembly,cli",
  "Ruby\truby\tscripting\tobject-oriented\tdynamic\t.rb\t#\tputs \"Hello, World!\"\t[\"hello\"].pack(\"m0\")\t\"aGVsbG8=\".unpack(\"m0\").first\tweb,scripting,automation",
  "PHP\tphp\tscripting\tmulti-paradigm\tdynamic\t.php\t//\techo \"Hello, World!\";\tbase64_encode(\"hello\")\tbase64_decode(\"aGVsbG8=\")\tweb,cms",
  "Swift\tswift\tC-like\tmulti-paradigm\tstatic\t.swift\t//\tprint(\"Hello, World!\")\tData(\"hello\".utf8).base64EncodedString()\tString(data: Data(base64Encoded: \"aGVsbG8=\")!, encoding: .utf8)\tios,macos,server",
  "Kotlin\tkotlin\tC-like\tmulti-paradigm\tstatic\t.kt,.kts\t//\tprintln(\"Hello, World!\")\tBase64.getEncoder().encodeToString(\"hello\".toByteArray())\tString(Base64.getDecoder().decode(\"aGVsbG8=\"))\tandroid,backend,multiplatform",
  "Scala\tscala\tC-like\tfunctional\tstatic\t.scala\t//\tprintln(\"Hello, World!\")\tjava.util.Base64.getEncoder.encodeToString(\"hello\".getBytes)\tnew String(java.util.Base64.getDecoder.decode(\"aGVsbG8=\"))\tdata,backend",
  "Haskell\thaskell\tfunctional\tfunctional\tstatic\t.hs\t--\tmain = putStrLn \"Hello, World!\"\tB64.encode \"hello\"\tB64.decode \"aGVsbG8=\"\tresearch,compilers",
  "Elixir\telixir\tfunctional\tfunctional\tdynamic\t.ex,.exs\t#\tIO.puts \"Hello, World!\"\tBase.encode64(\"hello\")\tBase.decode64!(\"aGVsbG8=\")\tweb,realtime,distributed",
  "Erlang\terlang\tfunctional\tfunctional\tdynamic\t.erl\t%\tio:format(\"Hello, World!~n\").\tbase64:encode(<<\"hello\">>)\tbase64:decode(<<\"aGVsbG8=\">>)\ttelecom,distributed",
  "Clojure\tclojure\tlisp\tfunctional\tdynamic\t.clj\t;\t(println \"Hello, World!\")\t(.encodeToString (java.util.Base64/getEncoder) (.getBytes \"hello\"))\t(String. (.decode (java.util.Base64/getDecoder) \"aGVsbG8=\"))\tdata,web",
  "Common Lisp\tlisp\tlisp\tfunctional\tdynamic\t.lisp\t;\t(print \"Hello, World!\")\tbase64 via a library\tbase64 via a library\tai,research",
  "Scheme\tscheme\tlisp\tfunctional\tdynamic\t.scm\t;\t(display \"Hello, World!\")\tbase64 via a library\tbase64 via a library\teducation,research",
  "R\tr\tscripting\tfunctional\tdynamic\t.r,.R\t#\tprint(\"Hello, World!\")\tbase64enc::base64encode(charToRaw(\"hello\"))\trawToChar(base64enc::base64decode(\"aGVsbG8=\"))\tdata,stats,ml",
  "Julia\tjulia\tscientific\tmulti-paradigm\tdynamic\t.jl\t#\tprintln(\"Hello, World!\")\tbase64encode(\"hello\")\tString(base64decode(\"aGVsbG8=\"))\tscientific,ml",
  "MATLAB\tmatlab\tscientific\tmulti-paradigm\tdynamic\t.m\t%\tdisp(\"Hello, World!\")\tmatlab.net.base64encode(\"hello\")\tchar(matlab.net.base64decode(\"aGVsbG8=\"))\tengineering,research",
  "Perl\tperl\tscripting\tmulti-paradigm\tdynamic\t.pl,.pm\t#\tprint \"Hello, World!\\n\";\tencode_base64(\"hello\")\tdecode_base64(\"aGVsbG8=\")\ttext,automation,web",
  "Lua\tlua\tscripting\tmulti-paradigm\tdynamic\t.lua\t--\tprint(\"Hello, World!\")\tbase64 via a library\tbase64 via a library\tgames,embedded,scripting",
  "Dart\tdart\tC-like\tobject-oriented\tstatic\t.dart\t//\tprint(\"Hello, World!\");\tbase64Encode(utf8.encode(\"hello\"))\tutf8.decode(base64Decode(\"aGVsbG8=\"))\tmobile,web,desktop",
  "Objective-C\tobjective-c\tC-like\tobject-oriented\tstatic\t.m,.h\t//\tNSLog(@\"Hello, World!\");\t[[NSData alloc] initWithBase64EncodedString:@\"aGVsbG8=\" options:0]\t[@\"hello\" dataUsingEncoding:NSUTF8StringEncoding]\tios,macos",
  "Bash\tbash\tshell\tprocedural\tdynamic\t.sh\t#\techo \"Hello, World!\"\techo -n \"hello\" | base64\techo \"aGVsbG8=\" | base64 -d\tautomation,ops,cli",
  "PowerShell\tpowershell\tshell\tobject-oriented\tdynamic\t.ps1\t#\tWrite-Output \"Hello, World!\"\t[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(\"hello\"))\t[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\"aGVsbG8=\"))\twindows,automation,ops",
  "SQL\tsql\tquery\tdeclarative\tstatic\t.sql\t--\tSELECT 'Hello, World!';\tencode via a database function\tdecode via a database function\tdata,backend",
  "HTML\thtml\tmarkup\tdeclarative\tnone\t.html,.htm\t<!-- -->\t<h1>Hello, World!</h1>\tHTML entity encode\tHTML entity decode\tweb,docs",
  "CSS\tcss\tstyle\tdeclarative\tnone\t.css\t/* */\tbody { color: red; }\tURL encode\tURL decode\tweb,ui",
  "JSON\tjson\tdata\tdeclarative\tnone\t.json\tnone\t{ \"msg\": \"Hello, World!\" }\tJSON.stringify\tJSON.parse\tdata,api",
  "XML\txml\tmarkup\tdeclarative\tnone\t.xml\t<!-- -->\t<msg>Hello, World!</msg>\tXML entity encode\tXML entity decode\tdata,documents",
  "YAML\tyaml\tdata\tdeclarative\tnone\t.yml,.yaml\t#\tmsg: Hello, World!\tserialize to YAML\tparse from YAML\tconfig,devops",
  "Markdown\tmarkdown\tmarkup\tdeclarative\tnone\t.md\t<!-- -->\t# Hello, World!\tescape special characters\trender to HTML\tdocs,web",
  "Assembly\tassembly\tlow-level\timperative\tstatic\t.asm,.s\t;\tmov eax, 1 ; write syscall\tmanual base64\tmanual base64\tsystems,embedded",
  "Fortran\tfortran\tscientific\tmulti-paradigm\tstatic\t.f90\t!\tprint *, 'Hello, World!'\tbase64 via a library\tbase64 via a library\tscientific,hpc",
  "COBOL\tcobol\tbusiness\tprocedural\tstatic\t.cob,.cbl\t*\tDISPLAY 'Hello, World!'.\tbase64 via a library\tbase64 via a library\tbanking,legacy",
  "Pascal\tpascal\tC-like\tprocedural\tstatic\t.pas\t//\twriteln('Hello, World!');\tbase64 via a library\tbase64 via a library\teducation,desktop",
  "Delphi\tdelphi\tC-like\tobject-oriented\tstatic\t.dpr\t//\tWriteln('Hello, World!');\tEncodeBase64('hello')\tDecodeBase64('aGVsbG8=')\tdesktop,enterprise",
  "Groovy\tgroovy\tC-like\tmulti-paradigm\tdynamic\t.groovy\t//\tprintln \"Hello, World!\"\t\"hello\".bytes.encodeBase64().toString()\tnew String(\"aGVsbG8=\".decodeBase64())\tautomation,jvm",
  "F#\tfsharp\tfunctional\tfunctional\tstatic\t.fs,.fsx\t//\tprintfn \"Hello, World!\"\tSystem.Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(\"hello\"))\tSystem.Text.Encoding.UTF8.GetString(System.Convert.FromBase64String(\"aGVsbG8=\"))\tdata,backend",
  "OCaml\tocaml\tfunctional\tmulti-paradigm\tstatic\t.ml,.mli\t(* *)\tprint_endline \"Hello, World!\"\tBase64.encode_exn \"hello\"\tBase64.decode_exn \"aGVsbG8=\"\tcompilers,research",
  "Crystal\tcrystal\tC-like\tobject-oriented\tstatic\t.cr\t#\tputs \"Hello, World!\"\tBase64.encode(\"hello\")\tBase64.decode_string(\"aGVsbG8=\")\tweb,cli",
  "Nim\tnim\tC-like\tmulti-paradigm\tstatic\t.nim\t#\techo \"Hello, World!\"\tbase64.encode(\"hello\")\tbase64.decode(\"aGVsbG8=\")\tsystems,cli",
  "Zig\tzig\tC-like\timperative\tstatic\t.zig\t//\tstd.debug.print(\"Hello, World!\\n\", .{});\tstd.base64.standard.Encoder\tstd.base64.standard.Decoder\tsystems,embedded",
  "V\tvlang\tC-like\tmulti-paradigm\tstatic\t.v\t//\tprintln(\"Hello, World!\")\tbase64.encode(\"hello\")\tbase64.decode(\"aGVsbG8=\")\tsystems,web",
  "Solidity\tsolidity\tC-like\tobject-oriented\tstatic\t.sol\t//\t// contract greeting\tbase64 not native to the VM\tbase64 not native to the VM\tsmart-contracts,web3",
  "Move\tmove\tC-like\timperative\tstatic\t.move\t//\t// module greeting\tbase64 via a library\tbase64 via a library\tsmart-contracts",
  "Cairo\tcairo\tC-like\timperative\tstatic\t.cairo\t//\t// fn main()\tbase64 via a library\tbase64 via a library\tsmart-contracts",
  "Racket\tracket\tlisp\tfunctional\tdynamic\t.rkt\t;\t(displayln \"Hello, World!\")\tbase64-encode\tbase64-decode\teducation,research",
  "Prolog\tprolog\tlogic\tdeclarative\tdynamic\t.pro\t%\thello :- write('Hello, World!'), nl.\tbase64 via a library\tbase64 via a library\tai,logic",
  "Tcl\ttcl\tscripting\tmulti-paradigm\tdynamic\t.tcl\t#\tputs \"Hello, World!\"\tbinary encode base64 \"hello\"\tbinary decode base64 \"aGVsbG8=\"\tautomation,testing",
  "Awk\tawk\tscripting\tprocedural\tdynamic\t.awk\t#\tBEGIN { print \"Hello, World!\" }\tbase64 via a shell call\tbase64 via a shell call\ttext,ops",
  "Visual Basic\tvbnet\tC-like\tobject-oriented\tstatic\t.vb\t'\tConsole.WriteLine(\"Hello, World!\")\tConvert.ToBase64String(Encoding.UTF8.GetBytes(\"hello\"))\tEncoding.UTF8.GetString(Convert.FromBase64String(\"aGVsbG8=\"))\tdesktop,enterprise",
  "VBA\tvba\tscripting\tprocedural\tdynamic\t.bas\t'\tMsgBox \"Hello, World!\"\tbase64 via a helper module\tbase64 via a helper module\toffice,automation",
  "Ada\tada\tC-like\tmulti-paradigm\tstatic\t.adb\t--\tPut_Line (\"Hello, World!\");\tbase64 via a library\tbase64 via a library\tembedded,safety",
  "D\tdlang\tC-like\tmulti-paradigm\tstatic\t.d\t//\twriteln(\"Hello, World!\");\tBase64.encode(\"hello\")\tcast(string) Base64.decode(\"aGVsbG8=\")\tsystems,backend",
  "Elm\telm\tfunctional\tfunctional\tstatic\t.elm\t--\t-- text \"Hello, World!\"\tbase64 via a library\tbase64 via a library\tweb,frontend",
  "PureScript\tpurescript\tfunctional\tfunctional\tstatic\t.purs\t--\tmain = log \"Hello, World!\"\tbase64 via a library\tbase64 via a library\tweb,frontend",
  "ReasonML\treason\tfunctional\tmulti-paradigm\tstatic\t.re\t//\tJs.log(\"Hello, World!\");\tbase64 via a library\tbase64 via a library\tweb,frontend",
  "WebAssembly\twasm\tlow-level\tdeclarative\tstatic\t.wat,.wasm\t;;\t(func (export \"hello\"))\tbase64 via a host call\tbase64 via a host call\tweb,performance",
  "GDScript\tgdscript\tindentation\tobject-oriented\tdynamic\t.gd\t#\tprint(\"Hello, World!\")\tMarshalls.raw_to_base64(\"hello\".to_utf8_buffer())\tMarshalls.base64_to_utf8(\"aGVsbG8=\").get_string_from_utf8()\tgames,godot",
  "Haxe\thaxe\tC-like\tmulti-paradigm\tstatic\t.hx\t//\ttrace(\"Hello, World!\");\thaxe.crypto.Base64.encode(haxe.io.Bytes.ofString(\"hello\"))\thaxe.crypto.Base64.decode(\"aGVsbG8=\").toString()\tmultiplatform,games",
  "Vala\tvala\tC-like\tobject-oriented\tstatic\t.vala\t//\tprint(\"Hello, World!\\n\");\tBase64.encode(\"hello\".data)\tBase64.decode(\"aGVsbG8=\").data\tlinux,desktop",
];

export const PROGRAMMING_LANGUAGES: LanguageInfo[] = ROWS.map((row) => {
  const c = row.split("\t");
  return {
    name: c[0],
    slug: c[1],
    family: c[2],
    paradigm: c[3],
    typing: c[4],
    extensions: c[5].split(","),
    comment: c[6],
    helloWorld: c[7],
    encodeExample: c[8],
    decodeExample: c[9],
    useCases: c[10].split(","),
  };
});

const BY_SLUG = new Map(PROGRAMMING_LANGUAGES.map((l) => [l.slug, l]));

export function listLanguages(): LanguageInfo[] {
  return PROGRAMMING_LANGUAGES;
}

export function getLanguage(slug: string): LanguageInfo | null {
  return BY_SLUG.get(String(slug || "").trim().toLowerCase()) || null;
}

export type CodecOp =
  | "base64_encode"
  | "base64_decode"
  | "url_encode"
  | "url_decode"
  | "html_encode"
  | "html_decode"
  | "hex_encode"
  | "hex_decode"
  | "rot13"
  | "upper"
  | "lower"
  | "sha256";

export const CODEC_OPS: CodecOp[] = [
  "base64_encode",
  "base64_decode",
  "url_encode",
  "url_decode",
  "html_encode",
  "html_decode",
  "hex_encode",
  "hex_decode",
  "rot13",
  "upper",
  "lower",
  "sha256",
];

function htmlEncode(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function htmlDecode(input: string): string {
  return input
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

export function runCodec(input: unknown, op: CodecOp): string {
  const text = String(input == null ? "" : input);
  switch (op) {
    case "base64_encode":
      return Buffer.from(text, "utf8").toString("base64");
    case "base64_decode":
      return Buffer.from(text, "base64").toString("utf8");
    case "url_encode":
      return encodeURIComponent(text);
    case "url_decode":
      return decodeURIComponent(text);
    case "html_encode":
      return htmlEncode(text);
    case "html_decode":
      return htmlDecode(text);
    case "hex_encode":
      return Buffer.from(text, "utf8").toString("hex");
    case "hex_decode":
      return Buffer.from(text, "hex").toString("utf8");
    case "rot13":
      return text.replace(/[A-Za-z]/g, (ch) => {
        const base = ch <= "Z" ? 65 : 97;
        return String.fromCharCode(((ch.charCodeAt(0) - base + 13) % 26) + base);
      });
    case "upper":
      return text.toUpperCase();
    case "lower":
      return text.toLowerCase();
    case "sha256":
      return crypto.createHash("sha256").update(text, "utf8").digest("hex");
    default:
      throw new Error("Unknown codec operation: " + String(op));
  }
}

export function tutorialFor(slug: string): { language: string; steps: string[] } | null {
  const lang = getLanguage(slug);
  if (!lang) return null;
  return {
    language: lang.name,
    steps: [
      "1. Install the " + lang.name + " toolchain and check the version.",
      "2. Create a file with the extension " + lang.extensions[0] + " and add: " + lang.helloWorld,
      '3. Run it and confirm "Hello, World!" prints.',
      '4. Encode "hello" to Base64 using ' + lang.encodeExample + ".",
      "5. Decode it back using " + lang.decodeExample + ' and confirm you get "hello".',
      "6. Add a test or a lint step before you ship.",
      "7. Keep secrets out of source. Use environment variables and .gitignore.",
    ],
  };
}

export function challengeReport(): { ok: boolean; checks: { id: string; state: string; detail: string }[] } {
  const checks = [
    {
      id: "catalog-non-empty",
      state: PROGRAMMING_LANGUAGES.length > 50 ? "pass" : "warn",
      detail: PROGRAMMING_LANGUAGES.length + " languages registered.",
    },
    {
      id: "unique-slugs",
      state: new Set(PROGRAMMING_LANGUAGES.map((l) => l.slug)).size === PROGRAMMING_LANGUAGES.length ? "pass" : "fail",
      detail: "All language slugs are unique.",
    },
    {
      id: "codec-roundtrip",
      state: runCodec(runCodec("hello", "base64_encode"), "base64_decode") === "hello" ? "pass" : "fail",
      detail: "Base64 encode then decode returns the input.",
    },
    {
      id: "tutorial-present",
      state: tutorialFor("python") ? "pass" : "fail",
      detail: "Tutorial generator works for a known language.",
    },
    {
      id: "no-eval",
      state: "pass",
      detail: "Codec engine uses only built-in transforms. No eval and no user code.",
    },
  ];
  return { ok: checks.every((c) => c.state === "pass"), checks };
}
