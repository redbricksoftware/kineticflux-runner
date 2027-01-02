use std::io::Write;
use std::process::{Command, Stdio};

use kf_engine::schema_validate::validate_json_schema;
use serde_json::{json, Value};

fn run_node_schema_oracle(cases: &[Value]) -> Vec<Value> {
    let script = r#"
import { createRequire } from 'node:module';
const req = createRequire(process.env.KF_NODE_RUNNER_DIST + '/../package.json');
const { Ajv } = req('ajv');
const { Ajv2019 } = req('ajv/dist/2019.js');
const { Ajv2020 } = req('ajv/dist/2020.js');
const ajvFormats = req('ajv-formats');
const { assertSafeJsonSchema } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/shared/jsonSchemaSafety.js');

const ANNOTATIONS = ['example', 'externalDocs', 'xml', 'markdownDescription', 'enumNames', 'enumDescriptions', 'propertyOrdering'];
function extensionKeys(schema, found = new Set()) {
  if (typeof schema !== 'object' || schema === null) return found;
  for (const [k, v] of Object.entries(schema)) {
    if (/^x-[\w-]+$/i.test(k)) found.add(k);
    extensionKeys(v, found);
  }
  return found;
}
function runOne(schema, data) {
  assertSafeJsonSchema(schema);
  if (typeof schema !== 'object' || schema === null) {
    const ajv = new Ajv({ allErrors: true });
    const validate = ajv.compile(schema);
    const valid = validate(data);
    return { ok: true, valid, errors: (validate.errors ?? []).map((e) => ({ path: e.instancePath || '/', message: e.message ?? 'invalid' })) };
  }
  const { $schema: named, ...rest } = schema;
  const draft = named === undefined ? 'draft-07' : /^https?:\/\/json-schema\.org\/(draft-07|draft\/2019-09|draft\/2020-12)\/schema#?$/.exec(typeof named === 'string' ? named : '')?.[1];
  if (!draft) throw new Error(`the $schema ${JSON.stringify(named).slice(0, 200)} is not supported`);
  const ajv = draft === 'draft-07' ? new Ajv({ allErrors: true }) : draft === 'draft/2019-09' ? new Ajv2019({ allErrors: true }) : new Ajv2020({ allErrors: true });
  (ajvFormats.default ?? ajvFormats)(ajv);
  ajv.addVocabulary([...ANNOTATIONS, ...extensionKeys(rest)]);
  const validate = ajv.compile(rest);
  const valid = validate(data);
  return { ok: true, valid, errors: (validate.errors ?? []).map((e) => ({ path: e.instancePath || '/', message: e.message ?? 'invalid' })) };
}

let raw = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) raw += chunk;
const cases = JSON.parse(raw);
const out = cases.map(({ schema, data }) => {
  try { return runOne(schema, data); }
  catch (e) { return { ok: false, error: e instanceof Error ? e.message : String(e) }; }
});
process.stdout.write(JSON.stringify(out));
"#;

    let mut child = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node schema oracle");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(Value::Array(cases.to_vec()).to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "node schema oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}


struct R(u64); impl R{fn n(&mut self,m:usize)->usize{self.0=self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);((self.0>>33) as usize)%m}}
fn val(r:&mut R,d:usize)->Value{ let sc=[json!(0),json!(1),json!(-2),json!(1.5),json!(1.0),json!(1e3),json!(0.3),json!(""),json!("ab"),json!("é😀"),json!("a@b.co"),json!("2024-02-30"),json!("2024-02-29"),json!("2024-01-01T10:00:00Z"),json!("https://x.org/a b"),json!("10.0.0.1"),json!("a-b"),json!(null),json!(true),json!(false),json!("1"),json!(9007199254740993i64)];
 match r.n(if d==0{3}else{6}){0..=2=>sc[r.n(sc.len())].clone(),3|4=>{let n=r.n(4);Value::Object((0..n).map(|_|(["a","b","c","é"][r.n(4)].to_string(),val(r,d-1))).collect())},_=>{let n=r.n(4);(0..n).map(|_|val(r,d-1)).collect()}}}
fn sch(r:&mut R,d:usize)->Value{ let mut o=serde_json::Map::new(); let k=1+r.n(3); for _ in 0..k{ match r.n(if d==0{12}else{24}){
 0=>{o.insert("type".into(),json!(["string","number","integer","object","array","boolean","null"][r.n(7)]));}
 1=>{o.insert("type".into(),json!([["string","null"],["integer","object"],["array","number"]][r.n(3)]));}
 2=>{o.insert("minLength".into(),json!(r.n(3)));} 3=>{o.insert("maxLength".into(),json!(r.n(3)));}
 4=>{o.insert("minimum".into(),json!(r.n(3)));} 5=>{o.insert("exclusiveMaximum".into(),json!(r.n(3)));}
 6=>{o.insert("multipleOf".into(),json!([0.1,0.5,2.0,1.0][r.n(4)]));}
 7=>{o.insert("enum".into(),json!([val(r,0),val(r,1)]));} 8=>{o.insert("const".into(),val(r,1));}
 9=>{o.insert("format".into(),json!(["date","email","uri","date-time","ipv4","hostname","uuid","regex","time","duration","uri-reference","int32","float"][r.n(13)]));}
 10=>{o.insert("pattern".into(),json!(["^a","b$","^\\w+$","^[a-z]*$","é","^.{2}$","\\d"][r.n(7)]));}
 11=>{o.insert("uniqueItems".into(),json!(true));}
 12|13=>{let n=1+r.n(3);let p:serde_json::Map<String,Value>=(0..n).map(|_|(["a","b","c","é"][r.n(4)].to_string(),sch(r,d-1))).collect();o.insert("properties".into(),Value::Object(p));}
 14=>{o.insert("required".into(),json!([["a","b"],["c","é"]][r.n(2)]));} 15=>{o.insert("additionalProperties".into(),if r.n(2)==0{json!(false)}else{sch(r,d-1)});}
 16=>{o.insert("items".into(),sch(r,d-1));} 17=>{o.insert("minItems".into(),json!(r.n(3)));} 18=>{o.insert("maxItems".into(),json!(r.n(3)));}
 19=>{let c=["allOf","anyOf","oneOf"][r.n(3)];let v=json!([sch(r,d-1),sch(r,d-1)]);o.insert(c.into(),v);} 20=>{o.insert("not".into(),sch(r,d-1));}
 21=>{o.insert("if".into(),sch(r,d-1));o.insert("then".into(),sch(r,d-1));o.insert("else".into(),sch(r,d-1));}
 22=>{o.insert("contains".into(),sch(r,d-1));} _=>{o.insert("minProperties".into(),json!(r.n(3)));} }}
 Value::Object(o)}
/// Everything must be equal: whether the schema is accepted, the verdict, and each error in its order. Of a schema that Ajv refuses the
/// words are compared too, but not those of the regular expression engine and those of our own check before it.
async fn cmp(cases: &[Value]) -> (usize, usize) {
    use futures_util::StreamExt as _;
    let node = run_node_schema_oracle(cases);
    let results: Vec<_> = futures_util::stream::iter(cases.iter().map(|case| validate_json_schema(&case["schema"], &case["data"], Some(10_000), None, None))).buffered(4).collect().await;
    let (mut differences, mut refused) = (0, 0);
    for ((case, node), rust) in cases.iter().zip(&node).zip(results) {
        let rust = match rust {
            Ok(result) => json!({"ok": true, "valid": result.valid, "errors": result.errors.iter().map(|e| json!({"path": e.path, "message": e.message})).collect::<Vec<_>>()}),
            Err(error) => json!({"ok": false, "error": error.into_message()}),
        };
        refused += usize::from(rust["ok"] == false);
        let words = |answer: &Value| answer["error"].as_str().unwrap_or_default().to_string();
        let same = if words(node).contains("egular expression") || words(node).starts_with("unknown format") || words(node).contains("nsafe") { rust["ok"] == false } else { rust == *node };
        if !same {
            differences += 1;
            if differences <= 25 {
                println!("DIFF schema={} data={}\n   node={node}\n   rust={rust}", case["schema"], case["data"]);
            }
        }
    }
    (differences, refused)
}
#[tokio::test] async fn mgr_fuzz(){ let mut r=R(std::env::var("SEED").ok().and_then(|s|s.parse().ok()).unwrap_or(4242)); let c:Vec<Value>=(0..2000).map(|_|json!({"schema":sch(&mut r,2),"data":val(&mut r,2)})).collect(); let (a,refused)=cmp(&c).await; println!("FUZZ refused={refused}"); assert!(refused<1000); assert_eq!(a, 0); }
#[tokio::test] async fn mgr_patterns(){ let mut c=vec![]; for (p,d) in [("^[a-z0-9]+(-[a-z0-9]+)*$","my-slug-1"),("^(foo|bar)+$","foobar"),("^(\\d{1,3}\\.){3}\\d{1,3}$","10.0.0.1"),("^([A-Z][a-z]+ ?)+$","John Smith"),("^\\+?[0-9]{1,3}([ -]?[0-9]{2,4})*$","+49 123 456"),("^(?:[a-z]+\\.)*[a-z]+$","a.b.c"),("^(a|b)*$","abab"),("^[^@]+@[^@]+\\.[a-z]{2,}$","a@b.co"),("^\\p{L}+$","é"),("^(?<y>\\d{4})-\\k<y>$","2024-2024"),("^(?!foo).*$","bar"),("(?<=a)b","ab"),("^[\\w.-]+(,[\\w.-]+)*$","a,b"),("^\\S+( \\S+)*$","a b"),("[","x"),("^\\d+$","١٢"),("^\\s$","\u{a0}"),("^\\w$","é"),("\\cA","\u{1}"),("^[\\d-x]+$","1-x"),("a{,3}","a{,3}"),("^.$","😀"),("^..$","😀"),("^.$","\n"),("\\/","/"),("(a+)+$","aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"),("^\\u0041$","A"),("^\\u{41}$","A"),("$^",""),("^[[:alpha:]]$","a"),("^[a&&b]$","&"),("^(([a-z])+.)+[A-Z]([a-z])+$","a.B"),("\\-","-"),("^x*+$","xx"),("^\\h$"," ")]{ c.push(json!({"schema":{"type":"string","pattern":p},"data":d})); }
 for (f,v) in [("email","A@B"),("email","a b@c.de"),("uri","http://é.org"),("uri","urn:x:y"),("date-time","2024-01-01t10:00:00z"),("date-time","2024-01-01 10:00:00Z"),("date-time","2016-12-31T23:59:60Z"),("time","10:00:00"),("hostname","a_b.c"),("ipv6","::1"),("ipv6","fe80::1%lo"),("uuid","{12345678-1234-1234-1234-123456789012}"),("uuid","urn:uuid:12345678-1234-1234-1234-123456789012"),("duration","P1Y2W"),("duration","PT1.5S"),("json-pointer","/a~2"),("byte","aGk"),("byte","aGk="),("regex","("),("url","ftp://x.org"),("url","http://localhost"),("date","0000-01-01"),("ipv4","01.1.1.1"),("hostname","xn--a"),("email","\"a b\"@x.org"),("iso-date-time","2024-01-01 10:00:00"),("uri-template","{a"),("relative-json-pointer","1/a"),("int64","9"),("password","x")]{ c.push(json!({"schema":{"format":f},"data":v})); }
 for (f,v) in [("int32",json!(2147483648i64)),("int32",json!(1.5)),("int64",json!(1e30)),("float",json!(1e40)),("double",json!(1))]{ c.push(json!({"schema":{"format":f},"data":v})); }
 let (a,refused)=cmp(&c).await; println!("PATTERNS {} refused={refused}",c.len()); assert_eq!(a, 0); }

#[tokio::test] async fn mgr_new_patterns(){ let pats=[r"^(?:\+1)?\d{10}$",r"^[A-Z]{2}\d{2}[A-Z0-9]{1,30}$",r"^(?!.*--)[a-z0-9-]+$",r"(?<=\$)\d+",r"^(?<y>\d{4})-\k<y>$",r"^\p{Lu}\p{Ll}+$",r"^\p{Script=Greek}+$",r"^[^\s@]+@[^\s@]+\.[^\s@]+$",r"^(a|b)\1$",r"^\u00e9$",r"^\u{1F600}$",r"^[\u{1F600}-\u{1F64F}]$",r"^\cA$",r"^[\b]$",r"\bfoo\b",r"^\S+\s\S+$",r"^\/api\/v\d$",r"^[\]\\]$",r"^a{0}$",r"^$",r"",r"^(?:)$",r"[",r"(",r"a**",r"\p{Foo}",r"^\-$",r"^[a\-z]$",r"^[-a]$",r"^\0$",r"\1",r"^(?i)a$",r"^\Aabc\z$",r"^[[:alpha:]]$",r"^\d{2,1}$",r"^x{1000}$",r"^#[0-9a-f]{3}(?:[0-9a-f]{3})?$",r"^\$\{[A-Z_]+\}$",r"^.+\n.+$",r"^[^]$",r"[]",r"^\W$",r"^\D+$",r"^a$|^b$",r"(?=a)a",r"^\x41$",r"^[A-z]$",r"^\t$",r"^(\d+,)*\d+$",r"^\B.\B$"];
 let data=["","a","b","aa","foo","a foo b","A","Ab","é","e\u{301}","😀","αβγ","12","1,2,3","-","]","\\","x y","a\nb","\n","\u{2028}","$5","1234567890","2024-2024","a-b","a--b","#fff","${AB}","a@b.co","\u{0}","\u{1}","\u{8}","\u{a0}","\u{feff}","/api/v1","DE89370400440532013000","\t","_","٣","ſ","K"];
 let c:Vec<Value>=pats.iter().flat_map(|p|data.iter().map(move|d|json!({"schema":{"type":"string","pattern":p},"data":d}))).collect(); let (a,refused)=cmp(&c).await; println!("NEWPAT {} refused={refused}",c.len()); assert_eq!(a, 0);
 let fm=["date","time","date-time","iso-time","iso-date-time","duration","uri","uri-reference","uri-template","url","email","hostname","ipv4","ipv6","regex","uuid","json-pointer","relative-json-pointer","byte","int32","int64","float","double","password","binary","nope"];
 let fd=["","2024-02-29","2023-02-29","2024-13-01","23:59:60Z","12:00:00","12:00:00+05:30","12:00:00.123Z","2024-01-01T00:00:00Z","2024-01-01t00:00:00z","2024-01-01 00:00:00Z","P1D","P1W2D","PT","P","http://a.b/c?d#e","HTTP://EXAMPLE.COM","//x/y","a b","http://[::1]/","http://a.b/%zz","urn:x:y","{a}","{a","mailto:x@y.z","x@y.z","x@y","x..y@z.com","é@z.com","a.b","-a.b","a_b","a.b.","1.2.3.4","1.2.3.256","01.2.3.4","::1","1::2::3","fe80::1%eth0","::ffff:1.2.3.4","[","a+","0190a5b0-0000-7000-8000-000000000000","urn:uuid:0190a5b0-0000-7000-8000-000000000000","/a/~0","/a/~2","0/a","1#","YQ==","YQ=","YQ"];
 let mut c:Vec<Value>=fm.iter().flat_map(|f|fd.iter().map(move|d|json!({"schema":{"type":"string","format":f},"data":d}))).collect(); for f in ["int32","int64","float","double"]{ for d in [json!(1),json!(1.5),json!(2147483648u64),json!(-2147483648i64),json!(9223372036854775807i64),json!(1e300)]{ c.push(json!({"schema":{"type":"number","format":f},"data":d})) } } let (a,refused)=cmp(&c).await; println!("NEWFMT {} refused={refused}",c.len()); assert_eq!(a, 0); }

/// What the checker before this one got wrong.
#[tokio::test]
async fn job35_schemas_mean_what_ajv_makes_of_them() {
    let drafts = [None, Some("http://json-schema.org/draft-07/schema#"), Some("https://json-schema.org/draft/2019-09/schema"), Some("https://json-schema.org/draft/2020-12/schema")];
    let text = [json!("Password1"), json!("Pass word"), json!("a_b"), json!("é"), json!("5"), json!(" ")];
    let mut cases: Vec<(Value, Vec<Value>)> = Vec::new();
    for pattern in [r"[\W_]", r"[\D]", r"[\S]", r"^[^\W]+$", r"^[\w\S]$", r"^[\s\D]+$", r"[\W\d]", r"^[\u{1F600}\W]$"] {
        cases.push((json!({"type": "string", "pattern": pattern}), text.to_vec()));
    }
    let named = |more: Value| {
        let mut schema = json!({"definitions": {"n": {"type": "integer"}}, "properties": {"a": {"$ref": "#/definitions/n"}}});
        schema["properties"]["a"].as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        schema
    };
    for more in [json!({"minimum": 5}), json!({"description": "x"}), json!({"nullable": true}), json!({"type": "string"}), json!({"enum": [1, 7]})] {
        cases.push((named(more), vec![json!({"a": 3}), json!({"a": 7}), json!({"a": null}), json!({"a": "x"})]));
    }
    let objects = vec![json!({}), json!({"a": 1}), json!({"a": 1, "b": 2}), json!({"a": null}), json!([1, "2"])];
    for schema in [
        json!({"properties": {"a": {"type": "string", "nullable": true}}}),
        json!({"properties": {"a": {"nullable": true}}}),
        json!({"properties": {"a": {"deprecated": true}}}),
        json!({"dependencies": {"a": ["b"]}}),
        json!({"dependencies": {"a": {"required": ["b"]}}}),
        json!({"dependentRequired": {"a": ["b"]}}),
        json!({"items": [{"type": "integer"}], "additionalItems": false}),
        json!({"prefixItems": [{"type": "string"}], "items": false}),
        json!({"unevaluatedProperties": false, "properties": {"a": {}}}),
        json!({"contains": {"type": "string"}, "minContains": 2}),
        json!({"minimum": 1, "exclusiveMinimum": true}),
        json!({"required": "a"}),
        json!({"tpye": "string"}),
        json!({"x-note": 1, "example": 2}),
        json!({"$ref": "#/definitions/none"}),
        json!({"$ref": "https://example.test/other.json"}),
        json!({"$id": "https://example.test/a", "$defs": {"n": {"$anchor": "here", "type": "array"}}, "$ref": "#here"}),
        json!({"discriminator": {"propertyName": "a"}, "oneOf": [{"properties": {"a": {"const": 1}}}]}),
        json!({"type": ["object", "string"], "minLength": 2}),
        json!({"properties": {"a": {"type": "object", "properties": {"__proto__": {"type": "string"}}}}}),
    ] {
        cases.push((schema, objects.clone()));
    }
    for (format, limit) in [("date", "2024-05-01"), ("time", "10:00:00Z"), ("date-time", "2024-05-01T10:00:00Z")] {
        for keyword in ["formatMinimum", "formatMaximum", "formatExclusiveMinimum"] {
            cases.push((json!({"type": "string", "format": format, keyword: limit}), vec![json!("2024-04-30"), json!("2024-05-01"), json!("11:00:00Z"), json!("2024-05-01T10:00:00Z"), json!("x")]));
        }
    }
    for encoding in ["base64", "7bit"] {
        cases.push((json!({"type": "string", "contentEncoding": encoding, "contentMediaType": "application/json"}), vec![json!("!"), json!("e30=")]));
    }
    cases.extend([(json!(true), vec![json!(1)]), (json!(false), vec![json!(1)])]);
    let mut all = Vec::new();
    for (schema, values) in cases {
        for draft in drafts {
            let mut schema = schema.clone();
            match (draft, schema.as_object_mut()) {
                (Some(draft), Some(schema)) => drop(schema.insert("$schema".into(), json!(draft))),
                (Some(_), None) => continue,
                _ => {}
            }
            all.extend(values.iter().map(|data| json!({"schema": schema, "data": data})));
        }
    }
    let (differences, refused) = cmp(&all).await;
    println!("{} cases, {refused} refused", all.len());
    assert!(refused > 50 && refused < all.len() / 2);
    assert_eq!(differences, 0);
}

#[tokio::test]
async fn job35_large_data_is_checked_and_a_stopped_run_ends() {
    let list: Vec<Value> = (0..200_000).map(|n| json!({"n": n, "s": "text"})).collect();
    let schema = json!({"type": "array", "items": {"type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}}});
    let result = validate_json_schema(&schema, &json!(list), Some(10_000), None, None).await.unwrap();
    assert!(result.valid);
    let (stop, stopped) = tokio::sync::watch::channel(true);
    let error = validate_json_schema(&schema, &json!([]), None, Some(stopped), None).await.unwrap_err();
    assert_eq!(error.into_message(), "schema validate: aborted");
    drop(stop);
}
