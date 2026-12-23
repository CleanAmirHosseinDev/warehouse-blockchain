/**
 * Jalali (Solar Hijri) <-> Gregorian conversion for input and display only.
 *
 * On-chain data and leaf hashes always use Gregorian businessDate (YYYYMMDD).
 * Jalali never enters a hash. Algorithm is the standard 33-year break
 * algorithm (same as jalaali-js, MIT).
 *
 * Supported range is limited to the business date range 1970-01-01..2099-12-31.
 */

const BREAKS = [-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181, 1210, 1635, 2060, 2097, 2192, 2262, 2324, 2394, 2456, 3178];

function div(a, b) {
  return ~~(a / b);
}

function mod(a, b) {
  return a - ~~(a / b) * b;
}

function jalCal(jy, withoutLeap) {
  const bl = BREAKS.length;
  const gy = jy + 621;
  let leapJ = -14;
  let jp = BREAKS[0];
  if (jy < jp || jy >= BREAKS[bl - 1]) throw new Error(`Invalid Jalali year: ${jy}`);

  let jump = 0;
  let i;
  for (i = 1; i < bl; i += 1) {
    const jm = BREAKS[i];
    jump = jm - jp;
    if (jy < jm) break;
    leapJ = leapJ + div(jump, 33) * 8 + div(mod(jump, 33), 4);
    jp = jm;
  }
  let n = jy - jp;
  leapJ = leapJ + div(n, 33) * 8 + div(mod(n, 33) + 3, 4);
  if (mod(jump, 33) === 4 && jump - n === 4) leapJ += 1;

  const leapG = div(gy, 4) - div((div(gy, 100) + 1) * 3, 4) - 150;
  const march = 20 + leapJ - leapG;

  if (withoutLeap) return { gy, march };

  if (jump - n < 6) n = n - jump + div(jump + 4, 33) * 33;
  let leap = mod(mod(n + 1, 33) - 1, 4);
  if (leap === -1) leap = 4;
  return { leap, gy, march };
}

function g2d(gy, gm, gd) {
  let d =
    div((gy + div(gm - 8, 6) + 100100) * 1461, 4) +
    div(153 * mod(gm + 9, 12) + 2, 5) +
    gd -
    34840408;
  d = d - div(div(gy + 100100 + div(gm - 8, 6), 100) * 3, 4) + 752;
  return d;
}

function d2g(jdn) {
  let j = 4 * jdn + 139361631;
  j = j + div(div(4 * jdn + 183187720, 146097) * 3, 4) * 4 - 3908;
  const i = div(mod(j, 1461), 4) * 5 + 308;
  const gd = div(mod(i, 153), 5) + 1;
  const gm = mod(div(i, 153), 12) + 1;
  const gy = div(j, 1461) - 100100 + div(8 - gm, 6);
  return { gy, gm, gd };
}

function j2d(jy, jm, jd) {
  const r = jalCal(jy, true);
  return g2d(r.gy, 3, r.march) + (jm - 1) * 31 - div(jm, 7) * (jm - 7) + jd - 1;
}

function d2j(jdn) {
  const gy = d2g(jdn).gy;
  let jy = gy - 621;
  const r = jalCal(jy, false);
  const jdn1f = g2d(gy, 3, r.march);
  let k = jdn - jdn1f;
  if (k >= 0) {
    if (k <= 185) {
      const jm = 1 + div(k, 31);
      const jd = mod(k, 31) + 1;
      return { jy, jm, jd };
    }
    k -= 186;
  } else {
    jy -= 1;
    k += 179;
    if (r.leap === 1) k += 1;
  }
  const jm = 7 + div(k, 30);
  const jd = mod(k, 30) + 1;
  return { jy, jm, jd };
}

function jalaliMonthLength(jy, jm) {
  if (jm <= 6) return 31;
  if (jm <= 11) return 30;
  return jalCal(jy, false).leap === 0 ? 30 : 29;
}

function isValidJalaliDate(jy, jm, jd) {
  return (
    Number.isInteger(jy) &&
    Number.isInteger(jm) &&
    Number.isInteger(jd) &&
    jy >= 1348 &&
    jy <= 1478 &&
    jm >= 1 &&
    jm <= 12 &&
    jd >= 1 &&
    jd <= jalaliMonthLength(jy, jm)
  );
}

function gregorianToJalali(gy, gm, gd) {
  if (!Number.isInteger(gy) || !Number.isInteger(gm) || !Number.isInteger(gd)) {
    throw new Error("Gregorian date parts must be integers");
  }
  const jdn = g2d(gy, gm, gd);
  const roundTrip = d2g(jdn);
  if (roundTrip.gy !== gy || roundTrip.gm !== gm || roundTrip.gd !== gd) {
    throw new Error(`Invalid Gregorian date: ${gy}-${gm}-${gd}`);
  }
  return d2j(jdn);
}

function jalaliToGregorian(jy, jm, jd) {
  if (!isValidJalaliDate(jy, jm, jd)) {
    throw new Error(`Invalid Jalali date: ${jy}/${jm}/${jd}`);
  }
  return d2g(j2d(jy, jm, jd));
}

/** Converts a businessDate (YYYYMMDD Gregorian) to Jalali parts. */
function businessDateToJalali(businessDate) {
  if (typeof businessDate !== "number" || !Number.isInteger(businessDate)) {
    throw new Error("businessDate must be an integer YYYYMMDD");
  }
  const gy = Math.floor(businessDate / 10000);
  const gm = Math.floor(businessDate / 100) % 100;
  const gd = businessDate % 100;
  return gregorianToJalali(gy, gm, gd);
}

/** Converts Jalali parts to businessDate (YYYYMMDD Gregorian). */
function jalaliToBusinessDate(jy, jm, jd) {
  const g = jalaliToGregorian(jy, jm, jd);
  return g.gy * 10000 + g.gm * 100 + g.gd;
}

/** Formats Jalali parts as "YYYY/MM/DD" for display. */
function formatJalali(jy, jm, jd) {
  return `${String(jy).padStart(4, "0")}/${String(jm).padStart(2, "0")}/${String(jd).padStart(2, "0")}`;
}

module.exports = {
  gregorianToJalali,
  jalaliToGregorian,
  isValidJalaliDate,
  jalaliMonthLength,
  businessDateToJalali,
  jalaliToBusinessDate,
  formatJalali
};
