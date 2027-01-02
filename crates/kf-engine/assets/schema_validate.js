;(function () {
  const io = globalThis.std;
  const puts = io.out.puts.bind(io.out);
  const { schema, data } = JSON.parse(io.in.readAsString());
  const { Ajv, Ajv2019, Ajv2020, addFormats } = globalThis.AjvOfRunner;
  for (const name of ['std', 'os', 'scriptArgs', 'print', 'console', '__loadScript', 'gc', 'bjson', 'navigator', 'performance', 'queueMicrotask', 'btoa', 'atob', 'DOMException', 'argv0', 'execArgv', 'AjvOfRunner']) delete globalThis[name];

  const isMemory = (err) => err === null || (err instanceof InternalError && /out of memory/.test(err.message));
  const text = (err) => (err instanceof Error ? err.message : String(err));
  class InvalidSchemaError extends Error {}

  // The same steps as in `schemaValidate.worker.ts` of the Node runner.
  /** Notes that OpenAPI and editors add to a schema. They say nothing about the data. */
  const ANNOTATIONS = ['example', 'externalDocs', 'xml', 'markdownDescription', 'enumNames', 'enumDescriptions', 'propertyOrdering'];

  /** The keys that are free for anybody's own notes: "x-…". */
  function extensionKeys(schema, found = new Set()) {
    if (typeof schema !== 'object' || schema === null) return found;
    for (const [key, value] of Object.entries(schema)) {
      if (/^x-[\w-]+$/i.test(key)) found.add(key);
      extensionKeys(value, found);
    }
    return found;
  }

  function validatorFor(schema) {
    // `logger`: Ajv would write its notes for a developer into the answer.
    if (typeof schema !== 'object' || schema === null) return { ajv: new Ajv({ logger: false }), schema };
    const { $schema: named, ...rest } = schema;
    const draft = named === undefined ? 'draft-07' : /^https?:\/\/json-schema\.org\/(draft-07|draft\/2019-09|draft\/2020-12)\/schema#?$/.exec(typeof named === 'string' ? named : '')?.[1];
    if (draft === undefined) {
      throw new InvalidSchemaError(`the $schema ${JSON.stringify(named).slice(0, 200)} is not supported. Use draft-07, 2019-09 or 2020-12, or leave it out`);
    }
    const options = { allErrors: true, logger: false };
    const ajv = draft === 'draft-07' ? new Ajv(options) : draft === 'draft/2019-09' ? new Ajv2019(options) : new Ajv2020(options);
    addFormats(ajv);
    ajv.addVocabulary([...ANNOTATIONS, ...extensionKeys(rest)]);
    return { ajv, schema: rest };
  }

  /** The error of ajv says "ignored", though it does not go on. */
  function readableError(message) {
    const format = /^unknown format "(.*?)" ignored in schema(.*)$/s.exec(message);
    return format ? `the format "${format[1]}" is not known${format[2]}. Known ones are date, time, date-time, email, uri, uuid, ipv4 and hostname` : message;
  }

  function check() {
    const { ajv, schema: withoutDraft } = validatorFor(schema);
    let validate;
    try {
      validate = ajv.compile(withoutDraft);
    } catch (err) {
      if (isMemory(err)) throw err;
      throw new InvalidSchemaError(readableError(text(err)));
    }
    const valid = validate(data);
    return { valid, errors: (validate.errors ?? []).map((e) => ({ path: e.instancePath || '/', message: e.message ?? 'invalid' })) };
  }

  let answer;
  try {
    answer = '{"ok":true,"isUndefined":false,"value":' + JSON.stringify(check()).toWellFormed() + '}';
  } catch (err) {
    answer = isMemory(err)
      ? '{"ok":false,"kind":"memory","message":"out of memory"}'
      : JSON.stringify({ ok: false, kind: err instanceof InvalidSchemaError ? 'user' : 'internal', message: text(err).slice(0, 2000).toWellFormed() });
  }
  puts(answer);
  io.out.flush();
})();
