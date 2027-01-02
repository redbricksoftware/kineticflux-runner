
;(function () {
  const io = globalThis.std;
  const puts = io.out.puts.bind(io.out);
  const input = JSON.parse(io.in.readAsString());
  const Handlebars = globalThis.Handlebars;
  for (const name of ['std', 'os', 'scriptArgs', 'print', 'console', '__loadScript', 'gc', 'bjson', 'navigator', 'performance', 'queueMicrotask', 'btoa', 'atob', 'DOMException', 'argv0', 'execArgv', 'Handlebars']) delete globalThis[name];

  const MAX_PARTIAL_DEPTH = 64;
  const isMemory = (err) => err === null || (err instanceof InternalError && /out of memory/.test(err.message));
  // The engine of Node says it in other words.
  const text = (err) =>
    (err instanceof Error ? err.message : String(err)).replace(/^cannot read property '(.*)' of (undefined|null)$/, "Cannot read properties of $2 (reading '$1')");

  // The same steps as in `render.ts` of the Node runner. Its note holds here too: never pass an option that allows
  // properties or methods of a prototype.
  function render({ template, data, strictMode, partials, maxBytes }) {
    const hb = Handlebars.create();
    let depth = 0;
    for (const [name, body] of Object.entries(partials)) {
      const compiled = hb.compile(body, { strict: strictMode, noEscape: false });
      hb.registerPartial(name, (context, options) => {
        depth += 1;
        if (depth > MAX_PARTIAL_DEPTH) {
          depth -= 1;
          throw new Error(`Partial recursion depth exceeded ${MAX_PARTIAL_DEPTH} (cyclic partial '${name}'?).`);
        }
        try {
          return compiled(context, options);
        } finally {
          depth -= 1;
        }
      });
    }
    let rendered;
    try {
      rendered = hb.compile(template, { strict: strictMode, noEscape: false })(data);
    } catch (err) {
      if (isMemory(err)) throw err;
      const message = text(err);
      throw new Error(`Template ${message.startsWith('Parse error') ? 'parse' : 'render'} failed: ${message}`);
    }
    // Half of a surrogate pair, which `lookup` can take out of a text, cannot be stored.
    rendered = rendered.toWellFormed();
    let bytes = rendered.length;
    if (bytes * 3 > maxBytes) {
      for (let i = 0; i < rendered.length; i++) {
        const unit = rendered.charCodeAt(i);
        // A pair is two units and four bytes.
        if (unit > 0x7f) bytes += unit > 0x7ff && (unit < 0xd800 || unit > 0xdfff) ? 2 : 1;
      }
    }
    if (bytes > maxBytes) throw new Error('rendered output exceeds 10 MB cap');
    return rendered;
  }

  let answer;
  try {
    answer = '{"ok":true,"isUndefined":false,"value":' + JSON.stringify(render(input)) + '}';
  } catch (err) {
    answer = isMemory(err)
      ? '{"ok":false,"kind":"memory","message":"out of memory"}'
      : '{"ok":false,"kind":"user","message":' + JSON.stringify(text(err).slice(0, 2000).toWellFormed()) + '}';
  }
  puts(answer);
  io.out.flush();
})();
