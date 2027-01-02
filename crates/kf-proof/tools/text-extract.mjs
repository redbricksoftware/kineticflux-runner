// Node's side of `job34_text_extract`: random pages and random DOCX files through `extract()` of the real runner.
// Arguments: seed, number of pages, number of DOCX files.
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const dist = process.env.KF_NODE_RUNNER_DIST;
const { extract } = await import(pathToFileURL(path.join(dist, 'components/text-extract/extract.js')).href);
const require = createRequire(path.join(dist, 'components/text-extract/extract.js'));
const JSZip = createRequire(require.resolve('mammoth'))('jszip');

let state = Number(process.argv[2]) >>> 0;
const random = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (list) => list[Math.floor(random() * list.length)];
const chance = (p) => random() < p;
const many = (low, high, make) => Array.from({ length: low + Math.floor(random() * (high - low + 1)) }, (_, i) => make(i));

const TAGS = ['p', 'div', 'span', 'b', 'a', 'h1', 'h3', 'h4', 'h6', 'ul', 'ol', 'li', 'li', 'li', 'pre', 'blockquote', 'table', 'thead', 'tbody', 'tr', 'tr', 'td', 'td', 'th', 'section', 'article', 'nav', 'header', 'footer', 'form', 'main', 'aside', 'dl', 'dt', 'dd', 'select', 'option', 'optgroup', 'button', 'body', 'head', 'html', 'title', 'script', 'style', 'textarea', 'xmp', 'svg', 'math', 'desc', 'foreignObject', 'mi', 'figure', 'address', 'x-y', 'svg:a', 'K', 'İx', 'scriptx', 'titles', 'styl', 'template', 'noscript', 'iframe', 'ruby', 'rt', 'rp', 'center', 'tfoot', 'details'];
const VOID = ['br', 'br', 'br', 'hr', 'img', 'input', 'wbr', 'meta', 'link', 'col', 'embed'];
const ENTITIES = ['&amp;', '&lt;', '&gt;', '&nbsp;', '&copy;', '&copy', '&copyx', '&copy=1', '&AMP', '&eacute;', '&Eacute', '&#65;', '&#x41;', '&#X1F600;', '&#128;', '&#150', '&#0;', '&#xD800;', '&#99999999999;', '&#;', '&#x;', '&#xg', '&', '&&amp;', '&foo;', '&notit;', '&notin;', '&not', '&Afr;', '&nGt;', '&acE;', '&ThickSpace;', '&NegativeThinSpace;', '&CounterClockwiseContourIntegral;', '&am', '&zwnj;', '&shy;', '&ZeroWidthSpace;', '&Tab;', '&NewLine;', '&#10;', '&#32;', '&ampamp;', '&hellip;', '&euro;', '&fjlig;', '&bne;', '&lbrace', '&lbrac', '&Aacut', '&frac12', '&frac1', '&there4;', '&there', '&sup', '&sup1', '&supe;', '&sup2x'];
const WORDS = ['a', 'Word', 'straße', 'ŉx', 'é', '😀', 'x y', '  two  ', '\n', ' ', '\t', '\r\n', '\u00a0', '\u200b', '\u3000', '\ufeff', '\u0085', '\u000b', '\f', ' end', 'start ', 'ﬁ', '>', '"', "'", '-->', ']]>', '<', '< ', '<3', '</', '</ >', '<>', '<!', '<?', '1 < 2', 'ς', '\0'];
const text = () => many(1, 3, () => (chance(0.3) ? pick(ENTITIES) : pick(WORDS))).join('');
const attribute = () => {
  const name = pick(['start', 'START', 'type', 'type', 'href', 'class', 'x', '"', 'a=b', "o'"]);
  const value = pick(['a', 'A', 'i', 'I', '1', '3', '27', '703', '3999', '5', '-2', '0', '1.5', 'abc', '', ' 7 ', '0x10', '1e3', '1e21', '&#49;', '&amp;', '2&copy=3', '&copy', '1&gt', '>', 'x y', 'https://a.example/?a=1&b=2']);
  return ' ' + pick([() => name, () => `${name}=${value}`, () => `${name}="${value}"`, () => `${name}='${value}'`, () => `${name} = "${value}"`, () => `${name}=`])();
};
// For a number that letters cannot show, the Node runner writes characters without a meaning, or fails. Not compared.
const inQuotes = (value) => pick([() => `"${value}"`, () => `'${value}'`, () => (/[\s>]/.test(value) || value === '' ? `"${value}"` : value + ' ')])();
const listAttributes = () => {
  const styled = chance(0.5);
  const start = () => ` ${pick(['start', 'START'])}=${inQuotes(pick(styled ? ['1', '3', '27', '703', '3890', '49', ' 7 ', '0x10', '1e3', '&#49;', '4&#57;', ''] : ['-2', '0', '1.5', 'abc', '', ' ', '1e21', '-1e-7', '0.000001', '1e400', '-1e400', '0b11', '0o17', '0x', '1_0', '+5', '5.', '.5', '12345678901234567890', '1&gt', '3&copy=1']))}`;
  const style = () => ` type=${inQuotes(pick(styled ? ['a', 'A', 'i', 'I', '&#97;'] : ['1', 'x', 'disc', '']))}`;
  return many(0, 3, () => pick([start, style])()).join('') + (chance(0.1) ? ' x="y"' : '');
};
const tag = (name) => `<${chance(0.1) ? name.toUpperCase() : name}${name === 'ol' ? listAttributes() : many(0, 1, attribute).join('')}${chance(0.05) ? ' ' : ''}${chance(0.06) ? '/' : ''}>`;
const node = (depth) => {
  const r = random();
  if (depth === 0 || r < 0.3) return text();
  if (r < 0.4) return tag(pick(VOID));
  if (r < 0.46) return pick(['<!-- c -->', '<!---->', '<!-->', '<!--->', '<!-- a -- b --!>', '<!doctype html>', '<?xml version="1.0"?>', '<![CDATA[x > y]]>', '<![CDAT[z]>', '<!-x>', '</3>', '</p>', '</br>', '</div foo="1">', '</title>', '</svg>', '</li>', '</table>']);
  if (r < 0.56) {
    const list = pick(['ul', 'ol']);
    return tag(list) + many(0, 5, () => (chance(0.85) ? tag('li') + many(0, 3, () => node(depth - 1)).join('') + (chance(0.8) ? '</li>' : '') : node(depth - 1)) + pick(['', '\n', ' '])).join('') + (chance(0.93) ? `</${list}>` : '');
  }
  const name = pick(TAGS);
  return tag(name) + many(0, 4, () => node(depth - 1)).join('') + (chance(0.85) ? `</${chance(0.1) ? name.toUpperCase() : name}${chance(0.1) ? ' ' : ''}>` : '');
};
const page = () => {
  let html = many(1, 5, () => node(5)).join(pick(['', '\n', ' ']));
  if (chance(0.2)) html = `<html><head><title>T&amp;t</title></head><body>${html}</body></html>`;
  if (chance(0.15)) html = html.slice(0, Math.floor(random() * html.length));
  if (chance(0.1) && !/<ol [^<]*(type|start)/i.test(html)) { const at = Math.floor(random() * html.length); html = html.slice(0, at) + pick(['<', '>', '/', '"', "'", '&', '=', '!', '-', ' ']) + html.slice(at); }
  return html.toWellFormed();
};

const NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"';
const escapeXml = (made) => made.replaceAll('&', '&amp;').replaceAll('<', '&lt;');
const wText = () => `<w:t${chance(0.5) ? ' xml:space="preserve"' : ''}>${escapeXml(pick(['Hello', ' world ', 'a  b', 'é😀', '', ' ', '\n', '\r\n', '\u0085', '\u2028', '1 < 2 & 3', '☒', 'x']))}${chance(0.2) ? pick(['&amp;', '&#65;', '&#x1F600;', '&quot;', '&apos;', '&gt;', '&#10;', '&#13;', '& ', '&;']) : ''}</w:t>`;
const inRun = (depth) => pick([wText, wText, wText, wText, () => '<w:tab/>', () => '<w:br/>', () => '<w:br w:type="page"/>', () => '<w:noBreakHyphen/>', () => '<w:softHyphen/>', () => '<w:cr/>', () => '<w:lastRenderedPageBreak/>',
  () => `<w:sym w:font="${pick(['Wingdings', 'Symbol', 'WEBDINGS', 'Wingdings 2', 'Arial'])}" w:char="${pick(['F0FC', 'F0A8', '41', 'F061', 'F0', '0x61', 'zz', 'F0zz', 'f0fc', '20'])}"/>`,
  () => '<w:instrText>PAGE</w:instrText>', () => `<w:fldChar w:fldCharType="${pick(['begin', 'separate', 'end'])}"/>`, () => '<w:delText>gone</w:delText>', () => '<w:footnoteReference w:id="1"/>',
  () => (depth > 0 ? `<w:pict><v:shape><v:textbox><w:txbxContent>${blocks(depth - 1)}</w:txbxContent></v:textbox></v:shape></w:pict>` : ''),
  () => (depth > 0 ? `<mc:AlternateContent><mc:Choice Requires="wps"><w:drawing><wps:txbx>${blocks(depth - 1)}</wps:txbx></w:drawing></mc:Choice>${chance(0.8) ? `<mc:Fallback>${chance(0.7) ? `<w:pict><v:rect><v:textbox><w:txbxContent>${blocks(depth - 1)}</w:txbxContent></v:textbox></v:rect></w:pict>` : inRun(depth - 1)}</mc:Fallback>` : ''}</mc:AlternateContent>` : '')])();
const run = (depth) => `<w:r>${chance(0.3) ? '<w:rPr><w:b/><w:rStyle w:val="x"/></w:rPr>' : ''}${many(1, 3, () => inRun(depth)).join('')}</w:r>`;
const checkbox = (inner) => `<w:sdt><w:sdtPr>${chance(0.6) ? '<w14:checkbox><w14:checked w14:val="1"/></w14:checkbox>' : '<w:alias w:val="x"/>'}</w:sdtPr>${chance(0.95) ? `<w:sdtContent>${inner}</w:sdtContent>` : ''}</w:sdt>`;
const inParagraph = (depth) => pick([() => run(depth), () => run(depth), () => run(depth), () => run(depth), () => `<w:hyperlink w:anchor="x">${run(depth)}</w:hyperlink>`, () => `<w:ins w:id="1">${run(depth)}</w:ins>`, () => `<w:del w:id="2">${run(depth)}</w:del>`, () => `<w:moveFrom>${run(depth)}</w:moveFrom>`, () => `<w:moveTo>${run(depth)}</w:moveTo>`, () => `<w:smartTag>${run(depth)}</w:smartTag>`, () => `<w:fldSimple w:instr="DATE">${run(depth)}</w:fldSimple>`, () => checkbox(run(depth)), () => `<w:bookmarkStart w:id="0" w:name="${pick(['_GoBack', 'mark'])}"/><w:bookmarkEnd w:id="0"/>`, () => '<w:proofErr w:type="spellStart"/>', () => '<!-- c -->', () => ' '])();
const paragraph = (depth) => `<w:p>${chance(0.35) ? `<w:pPr>${chance(0.5) ? '<w:jc w:val="center"/>' : ''}${chance(0.4) ? '<w:rPr><w:del w:id="3"/></w:rPr>' : '<w:rPr><w:b/></w:rPr>'}</w:pPr>` : ''}${many(0, 4, () => inParagraph(depth)).join('')}</w:p>`;
const cell = (depth) => `<w:tc>${chance(0.5) ? `<w:tcPr>${chance(0.4) ? `<w:gridSpan w:val="${pick(['2', '3', '1', '', 'x', '2x'])}"/>` : ''}${chance(0.6) ? pick(['<w:vMerge/>', '<w:vMerge w:val="continue"/>', '<w:vMerge w:val="restart"/>', '<w:vMerge w:val=""/>']) : ''}</w:tcPr>` : ''}${blocks(depth - 1)}</w:tc>`;
const table = (depth) => `<w:tbl><w:tblPr/><w:tblGrid/>${many(0, 4, () => (chance(0.05) ? '<w:bookmarkStart w:id="4" w:name="between"/>' : '') + `<w:tr>${chance(0.12) ? '<w:trPr><w:del w:id="5"/></w:trPr>' : chance(0.1) ? '<w:trPr><w:tblHeader/></w:trPr>' : ''}${many(0, 4, () => cell(depth)).join('')}${chance(0.04) ? '<w:bookmarkStart w:id="6" w:name="in"/>' : ''}</w:tr>`).join('')}</w:tbl>`;
function blocks(depth) {
  return many(0, 3, () => (depth > 0 && chance(0.25) ? table(depth) : depth > 0 && chance(0.1) ? checkbox(blocks(depth - 1)) : paragraph(depth))).join(pick(['', '\n  ']));
}
const docx = async () => {
  const zip = new JSZip();
  let main = 'word/document.xml';
  let xml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document ${NS}><w:body>${blocks(3)}${blocks(3)}<w:sectPr/></w:body></w:document>`;
  if (chance(0.1)) xml = xml.replaceAll(/([</ ])w:/g, '$1n:').replace('xmlns:w=', 'xmlns:n=');
  if (chance(0.1)) xml = xml.replace('http://schemas.openxmlformats.org/wordprocessingml/2006/main', 'http://purl.oclc.org/ooxml/wordprocessingml/main');
  if (chance(0.05)) xml = '\ufeff' + xml;
  if (chance(0.3)) {
    main = pick(['word/document2.xml', 'doc/main.xml']);
    zip.file('_rels/.rels', `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r0" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>${chance(0.2) ? '<Relationship Id="r2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="missing.xml"/>' : ''}<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="${chance(0.5) ? '/' : ''}${main}"/></Relationships>`);
  }
  docx.damaged = chance(0.06);
  if (docx.damaged) { const at = Math.floor(random() * xml.length); xml = xml.slice(0, at) + pick(['<', '>', '&', '&x;', '"', '/', '</w:p>', '<w:p>', '<![CDATA[x]]>', '<a', '']) + (chance(0.5) ? xml.slice(at) : ''); }
  if (!chance(0.02)) zip.file(main, xml);
  docx.last = xml.slice(-1200).toWellFormed();
  return zip.generateAsync({ type: 'nodebuffer', compression: pick(['STORE', 'DEFLATE']), streamFiles: chance(0.3) });
};

const result = async (format, data) => {
  try {
    return { ok: (await extract(format, data)).toWellFormed() };
  } catch (error) {
    return { error: String(error.message) };
  }
};
const cases = [];
for (let n = Number(process.argv[3]); n > 0; n--) {
  const html = page();
  cases.push({ html, node: await result('html', html) });
}
for (let n = Number(process.argv[4]); n > 0; n--) {
  const bytes = await docx();
  cases.push({ docx: bytes.toString('base64'), xml: docx.last, damaged: docx.damaged, node: await result('docx', bytes) });
}
process.stdout.write(JSON.stringify(cases));
