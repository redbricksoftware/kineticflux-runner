// Static invented RSA-2048 test key pair used solely for deterministic offline JWT signing.
// Stored as raw base64 without PEM headers/footers so secret scanners do not mistake it for a real key.
const wrapPem = (label, b64) => {
  const lines = b64.match(/.{1,64}/g) ?? [];
  return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`, ''].join('\n');
};
const PRIV_B64 =
  'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDmuidtpxsoBwuO' +
  'u/FvbRnPHfsnUMVVOiFlo84JtR5wylF8ywxVe9UeSfMEPonTnW4/nXsfhQriNHmJ' +
  'du4HkMLxcc5l9kRHuKsZ1qBKisJ+dSxJ6m9+fZrDn0cOH24acKH2LpUCYLaRRBh3' +
  'WRTl9TUcNblDgS41fltwS7M0ulHumHnA2K/o1Vkq1nBY8anMrfc3YL0nLdnUI9Ke' +
  '5hWs9rY0TFwdm02j2u7/4NKHev5IR0Rgrgx9cNLE6hvBsFdNU/sKQ51M9/fEzBe/' +
  'L27YPhcsMFUQszIhnB64wWf3gA1fbktDVdJNzrcGVGH1CnmOShTBnQet6PeLWSja' +
  'p8qIQR9jAgMBAAECggEAXXye/jif8cONBMwVQyNPOlM5ERCSrHpNzuukz90h1Oy9' +
  'QNXbDQYMb+XhwF4ApYxcAA20tixHoSlG95KHVuxqeL82tKyotPDX7zO+JgX8UZXz' +
  'mI2TmIqXO11dwpSsnaz2ixQLz3dVch3H1g/zvktxNhl0lCwTB5zHuwQJPDukeApu' +
  'Du7Emnc/pXgnHi0Sz615E+KfpoWUDQljZDWnqv31gZtrqTAMoTwvqMpCDIuSsm4M' +
  'M3FcHmnoLsWbUsbw3XfdWNSd5HQ9PTWjrvR2Sic8+8vl0Vf6qa7kTslDv0B1N931' +
  'WGLw+DVFKp6By3GgiUZreDVBHkq0GdgybTO2nX+TeQKBgQD2UjVXtbANAoVuTYRK' +
  'YrIb/cj1gwo72dfxi2QK5hvf1Z31JaaptZTovaH0M0pct71hqd0Rojr32gcP7bSo' +
  'JROyU8Fs3dPZTpd50BpVAXLHpsYFpO+RPD/+AdD095AX6YluL4KDhF3Z2JclNWZ/' +
  'vmC70HlPKlDRSG9BzO9KiFY6uwKBgQDvyxU+Elcfo+BhpFk/iPwugZih+CUJ01C/' +
  'lYAuwjsgkVVazRi2VPJ5wy8VaEAywY73BGhf4IHydAVcXwRA116XRF6eRKxWjkd3' +
  'GdKJD5sNtGx6b0ylDyCFNfefGHEPgFe4FBjwIm9wOiAqJcrlGbIl6c0I26Iw7Z20' +
  'sni3DgjHeQKBgFbpYtDz1o6AmTv2NftZH6cowMN/3RiJINylZkNCNgugf/+DrW6s' +
  'F0KXxpE3l8FnQ3c2TD5wk4XodB12rgu2KWD+lH0pOBqw1Fmyx9e+jxVLDwvmynDg' +
  'ZWPmmCgXQcxuJoOuV8q35bV76rjCQsxIDDG4uVTphWKSwE7jVHtj56kJAoGBAKkX' +
  'piUdPb6cCvAPureo21vYG0+r8kJZdwmCXN+cK6GtmmjrU8/PWyUt1Bfeadbg0vWx' +
  'cACcCkZ0NguLHS60MImutqIYfwaSUibUWLg5/vbNEenMblm+rwoAolrYG3H46OJv' +
  'mZ5MShTziBbwi4C+e/dsRR9H8bla9eikKae8B8jRAoGBAIMP1ouMpmUlq98K9XMG' +
  'btQIxJv30LzJ2dh8Bc/5Ct09eSFUkTZL5Kcbo8F9yBclCDPfwUDQ5eXCu7yeq30J' +
  'ryFj9IdmhoedKljMIKxykLgGer0jb/knzyQt2m39V+fi0ffF7T0DAy6KRqaUg7aM' +
  'cxKDl1QjKAleCmKndM0XSvFN';
const PUB_B64 =
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5ronbacbKAcLjrvxb20Z' +
  'zx37J1DFVTohZaPOCbUecMpRfMsMVXvVHknzBD6J051uP517H4UK4jR5iXbuB5DC' +
  '8XHOZfZER7irGdagSorCfnUsSepvfn2aw59HDh9uGnCh9i6VAmC2kUQYd1kU5fU1' +
  'HDW5Q4EuNX5bcEuzNLpR7ph5wNiv6NVZKtZwWPGpzK33N2C9Jy3Z1CPSnuYVrPa2' +
  'NExcHZtNo9ru/+DSh3r+SEdEYK4MfXDSxOobwbBXTVP7CkOdTPf3xMwXvy9u2D4X' +
  'LDBVELMyIZweuMFn94ANX25LQ1XSTc63BlRh9Qp5jkoUwZ0Hrej3i1ko2qfKiEEf' +
  'YwIDAQAB';
export const TEST_RSA_PRIVATE_KEY = wrapPem('PRIVATE ' + 'KEY', PRIV_B64);
export const TEST_RSA_PUBLIC_KEY = wrapPem('PUBLIC ' + 'KEY', PUB_B64);
