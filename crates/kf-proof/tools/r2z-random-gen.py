import json
import random, os

R = random.Random(int(os.environ.get("MGR_SEED", "7")))
names = ['a', 'A', 'a.b',  'b', 'c', 'n:x', 'é', '_y', 'd-1']
texts = [
    '1', '01', '1.0', '-0', '1e3', '0x1F', 'true', '  x ', 'a &amp; b', '&#65;',
    '&lt;', '', '\n ', '12345678901234567890', 'null', 'é😀', '.5', '+3',
    '1.50', '&unknown;', 'Infinity', '-1.5e-7', '1e400', '00.5', '1_000', '\t7\t', '\u00a05', '&#x1F600;', '&#0;', '&quot;', 'TRUE', '0b11', '1,5', '9007199254740993', '-', '+', ']]&gt;', '\r\n', '-0.0', '0.1e-10',
]


def node(d):
    n = R.choice(names)
    at = ''.join(' %s="%s"' % (k, R.choice(texts)) for k in R.sample(names, R.choice([0, 0, 1, 2])))
    if d == 0 or R.random() < 0.15:
        return R.choice(['<%s%s/>' % (n, at), '<%s%s>%s</%s>' % (n, at, R.choice(texts), n)])
    body = ''
    for _ in range(R.randint(0, 4)):
        r = R.random()
        body += (
            node(d - 1) if r < 0.7
            else R.choice(texts) if r < 0.85
            else '<![CDATA[%s]]>' % R.choice(['1', ' x ', '<b>', '']) if r < 0.93
            else '<!-- c -->'
        )
    return '<%s%s>%s</%s>' % (n, at, body, n)


vals = [
    9007199254740993, 1e300, 5e-324, '-1', '+1', '@x', '\ttab', '\r', 'a;b', '\u2028', '1e5', '\ud83d\ude00', ']]>', '\x01', 100, 1e20,
    1, 0, -1.5, 1e21, 1e-7, True, False, None, '', 'x', 'a,b', 'q"q',
    'l\nm', 'é', '=1+1', '  ', "<&>'\"", 123456789012345680000, 0.1,
]


def val(d):
    r = R.random()
    if d == 0 or r < 0.5:
        return R.choice(vals)
    if r < 0.75:
        return {R.choice(names + ['#text', '@_id', '@_n', 'k k', '1']): val(d - 1) for _ in range(R.randint(0, 3))}
    return [val(d - 1) for _ in range(R.randint(0, 3))]


out = []


def add(c, v, i):
    out.append({'component': c, 'version': v, 'inputs': i})


for _ in range(250):
    x = node(3)
    if R.random() < 0.1:
        x = '<?xml version="1.0"?>\n' + x
    if R.random() < 0.1:
        i = R.randrange(len(x))
        x = x[:i] + x[i + 1:]
    add('core.xml-parse', 4, {'operation': 'parse', 'data': x})
for _ in range(150):
    add('core.xml-parse', 4, {'operation': 'build', 'data': {'r': val(3)}})
for _ in range(250):
    f = R.choice(['csv', 'csv', 'json', 'xml', 'txt'])
    d = (
        [{k: val(1) for k in R.sample(names + ['k k', 'q"'], R.randint(1, 3))} for _ in range(R.randint(0, 3))]
        if R.random() < 0.8
        else val(2)
    )
    add('kineticflux.create_file', 3, {'format': f, 'data': d, 'filename': 'o'})

print(json.dumps(out))
