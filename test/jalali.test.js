const { expect } = require("chai");
const {
  gregorianToJalali,
  jalaliToGregorian,
  isValidJalaliDate,
  jalaliMonthLength,
  businessDateToJalali,
  jalaliToBusinessDate,
  formatJalali
} = require("../src/jalali");

describe("jalali (input/display conversion only)", function () {
  it("converts known dates", function () {
    expect(gregorianToJalali(1979, 2, 11)).to.deep.equal({ jy: 1357, jm: 11, jd: 22 });
    expect(gregorianToJalali(2024, 3, 20)).to.deep.equal({ jy: 1403, jm: 1, jd: 1 });
    expect(gregorianToJalali(2025, 3, 20)).to.deep.equal({ jy: 1403, jm: 12, jd: 30 });
    expect(gregorianToJalali(2025, 3, 21)).to.deep.equal({ jy: 1404, jm: 1, jd: 1 });
    expect(gregorianToJalali(2026, 3, 21)).to.deep.equal({ jy: 1405, jm: 1, jd: 1 });
    expect(jalaliToGregorian(1403, 1, 1)).to.deep.equal({ gy: 2024, gm: 3, gd: 20 });
    expect(jalaliToGregorian(1357, 11, 22)).to.deep.equal({ gy: 1979, gm: 2, gd: 11 });
  });

  it("handles leap years and Esfand length", function () {
    expect(jalaliMonthLength(1403, 12)).to.equal(30);
    expect(jalaliMonthLength(1404, 12)).to.equal(29);
    expect(jalaliMonthLength(1403, 1)).to.equal(31);
    expect(jalaliMonthLength(1403, 7)).to.equal(30);
    expect(isValidJalaliDate(1403, 12, 30)).to.equal(true);
    expect(isValidJalaliDate(1404, 12, 30)).to.equal(false);
    expect(jalaliToGregorian(1403, 12, 30)).to.deep.equal({ gy: 2025, gm: 3, gd: 20 });
  });

  it("round-trips every range boundary and sampled dates", function () {
    for (let i = 0; i < 4000; i++) {
      const dayOffset = i * 12; // covers 1970..2100+ range in steps
      const d = new Date(Date.UTC(1970, 0, 1 + dayOffset));
      const gy = d.getUTCFullYear();
      const gm = d.getUTCMonth() + 1;
      const gd = d.getUTCDate();
      if (gy > 2099) break;
      const j = gregorianToJalali(gy, gm, gd);
      const g = jalaliToGregorian(j.jy, j.jm, j.jd);
      expect(g, `${gy}-${gm}-${gd}`).to.deep.equal({ gy, gm, gd });
    }
    expect(businessDateToJalali(20240320)).to.deep.equal({ jy: 1403, jm: 1, jd: 1 });
    expect(jalaliToBusinessDate(1403, 1, 1)).to.equal(20240320);
    expect(businessDateToJalali(19700101).jy).to.be.a("number");
    expect(jalaliToBusinessDate.apply(null, Object.values(businessDateToJalali(20991231)))).to.be.lte(20991231);
  });

  it("formats Jalali dates", function () {
    expect(formatJalali(1403, 1, 1)).to.equal("1403/01/01");
    expect(formatJalali(1357, 11, 22)).to.equal("1357/11/22");
  });

  it("rejects invalid dates and out-of-range Jalali years", function () {
    expect(isValidJalaliDate(1403, 13, 1)).to.equal(false);
    expect(isValidJalaliDate(1403, 0, 1)).to.equal(false);
    expect(isValidJalaliDate(1403, 1, 32)).to.equal(false);
    expect(isValidJalaliDate(1347, 12, 29)).to.equal(false);
    expect(isValidJalaliDate(1479, 1, 1)).to.equal(false);
    expect(isValidJalaliDate(1348, 10, 11)).to.equal(true);
    expect(() => jalaliToGregorian(1403, 13, 1)).to.throw(/Invalid Jalali date/);
    expect(() => gregorianToJalali(2026, 2, 30)).to.throw(/Invalid Gregorian date/);
    expect(() => gregorianToJalali(2026.5, 1, 1)).to.throw(/integers/);
    expect(() => businessDateToJalali("20261201")).to.throw(/integer/);
  });
});
