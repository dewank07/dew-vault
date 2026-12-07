// Turns whatever people type into one stored format: +<country><number>.
// Indian numbers need no country code: 98765 43210, 098765-43210, 91 98765 43210 → +919876543210.
// Anything typed with + or 00 is kept as that country's number.
export function normPhone(input) {
  let v = String(input ?? '').trim().replace(/[\s().\-]/g, '');
  if (v.startsWith('00')) v = '+' + v.slice(2);
  if (!v.startsWith('+')) {
    v = v.replace(/^0+/, '');                  // trunk prefix, e.g. 09876543210
    if (/^\d{10}$/.test(v)) v = '+91' + v;
    else if (/^91\d{10}$/.test(v)) v = '+' + v;
  }
  v = v.replace(/^\+910(\d{10})$/, '+91$1');   // +91 0 98765 43210
  if (!/^\+\d{8,15}$/.test(v)) throw new Error('Enter a 10-digit mobile number, or start with + for numbers outside India');
  return v;
}
