/**
 * What the eclipse switch looks like: a satin metal track, a glass lens, and the sun, corona and
 * moon inside it — and `paint`, which lays all of it out for one `p` (see lib/eclipse.ts).
 * Brought in from the owner's eclipse-toggle component. Everything is plain CSS and SVG.
 *
 * CSP: the web entry allows `style-src 'self'` only, so the rules live in a constructed
 * stylesheet and changing values are set through `element.style` — never a `<style>` tag or a
 * `style="…"` attribute in the markup below.
 */
import { type EclipseMotion, MOON_R, SUN_R, clamp, coverage, moonOffset, smooth } from "../../lib/eclipse";

/** Drawing units of the whole switch; it scales with its width. */
const W = 240;
const H = 88;
const LENS_W = 96;
const LENS_H = 76;
/** How far the lens travels, in drawing units; also the length of a full drag. */
const TRAVEL = 132;
export const TRAVEL_SHARE = TRAVEL / W;
/** The moon grows to this radius once night has come. */
const NIGHT_MOON_R = 22;

const CSS = `
:host{display:block;position:relative;aspect-ratio:${W}/${H};border-radius:999px}
*{box-sizing:border-box}
.control{position:absolute;inset:0;container-type:inline-size;border-radius:999px}
.stage{position:absolute;inset:0;--u:calc(100cqw / 1136)}
.stage *{pointer-events:none}
.abs,.bezel,.drop,.well,.well>*,.lens,.glass,.glass::before,.glass::after,.caustic,.reflection,.orbit{position:absolute;inset:0;border-radius:9999px}

.drop{box-shadow:0 calc(14 * var(--u)) calc(34 * var(--u)) calc(-10 * var(--u)) #0b070575,0 calc(3 * var(--u)) calc(8 * var(--u)) #0b070538}
.bezel{box-shadow:0 0 calc(3 * var(--u)) #22170f40;
  background:conic-gradient(from 0deg,#a4a19f,#f8f6f1 36deg,#97928e 54deg,#444041 68deg,#484545 76deg,#f7f1e9 94deg,#a29484 100deg,#fffefa 104deg 119deg,#f4ede7 139deg,#887e76 159deg,#b9b2ad 184deg,#e8e2d9 225deg,#aca398 237deg,#58514d 251deg,#d8d0c8 268deg,#dfd6cb 282deg,#fffcf8 291deg,#fff 308deg,#a29c94 320deg,#85807d 340deg,#a4a19f)}
.well{inset:calc(5.5 * var(--u));overflow:hidden;background:#100e10}
.well>*{inset:0}
.sat-night{background:
  radial-gradient(ellipse 24% 36% at 49% 21%,#423d34,#39332ce6 26%,transparent 86%),
  radial-gradient(ellipse 48% 70% at 58% -4%,#4d4946,#363130 59%,transparent 85%),
  radial-gradient(ellipse 31% 90% at 113% 78%,#65584b 0%,#574b40 60%,transparent),
  radial-gradient(ellipse 34% 70% at 21% 15%,#201e1e 16%,transparent 100%),
  radial-gradient(ellipse 62.6% 160% at 61.7% -5.4%,#100e10 56%,#131112 76%,#1c1918 85%,#322c29 94%,#473f39 100%,#675f57 109%,#6f665e 115%,#554c46 130%)}
.sat-day{background:
  repeating-linear-gradient(22deg,#fcfcfc06,#8e8c8c03 .6%,transparent 1.1%),
  radial-gradient(ellipse 22% 90% at 96% 55%,#f6f5f5 0%,#eeeded9c 45%,transparent 84%),
  radial-gradient(ellipse 40% 70% at 48% 62%,#ddddde 0%,#e3e2e3 38%,transparent 85%),
  radial-gradient(ellipse 30% 60% at 52% 20%,#f7f6f6 4%,#f2f1f1 32%,transparent 99%),
  radial-gradient(ellipse 49% 90% at 25% 110%,#c3c1c1 0%,transparent 74%),
  linear-gradient(147deg,#e2e1e2 3%,#f1f0f1 35%,#edeced 70%,#f1f0f0 86%,#e4e4e4)}
.dust{opacity:0}
.dust circle{fill:#fff}
.shade{background:#08080bd6;opacity:0}
.sheen{background:linear-gradient(104deg,transparent 36%,#fff6e91c 47%,#fff6e926 50%,#fff6e91c 53%,transparent 64%);width:140%;left:-20%;inset:0 auto 0 -20%;border-radius:0}
.lip{box-shadow:inset 0 calc(9 * var(--u)) calc(12 * var(--u)) #1a120d73,inset 0 calc(-7 * var(--u)) calc(10 * var(--u)) #ffeedb2e}
.well>.halo{inset:50% auto auto 50%;width:62%;aspect-ratio:1;translate:-50% -50%;border-radius:50%}
.halo.warm{background:radial-gradient(closest-side,#fff4dd 0%,#ffe6bf99 35%,#ffd9a024 70%,transparent 100%)}
.halo.cool{background:radial-gradient(closest-side,#dfe6ff55 0%,#b5c4ff22 45%,transparent 100%)}

.traveler{position:absolute;left:50%;top:50%;width:${(LENS_W / W) * 100}%;height:${(LENS_H / H) * 100}%;translate:-50% -50%;transition:scale 160ms cubic-bezier(.23,1,.32,1)}
:host([data-pressed]) .traveler{scale:.955}
.lens{transform-origin:50% 50%;box-shadow:calc(9 * var(--u)) calc(13 * var(--u)) calc(30 * var(--u)) #150d0852,0 calc(4 * var(--u)) calc(9 * var(--u)) #170e0a40,0 0 calc(2 * var(--u)) #241d1880}
.lens::after{content:"";position:absolute;inset:0;border-radius:inherit;background:radial-gradient(ellipse 20% 12% at 76% 95%,#fffbf6ba,#ffe2b73b 29%,transparent 58%),radial-gradient(ellipse 34% 15% at 85% 99%,#ffdbaf5c,transparent 82%);box-shadow:inset 0 0 calc(10 * var(--u)) #ffe1c780;mask-image:linear-gradient(136deg,#000 14%,transparent 38% 55%,#000 84%);-webkit-mask-image:linear-gradient(136deg,#000 14%,transparent 38% 55%,#000 84%)}
.glass{filter:blur(calc(.6 * var(--u)));background:conic-gradient(from 0deg,#eeeae7,#a59c94 21deg,#463f3e 42deg,#34312f 60deg,#67605a 85deg,#ab9b88 97deg,#fffefb 112deg,#fff 153deg,#fffaf3 179deg,#c0b7ad 194deg,#625951 209deg,#38322e 227deg,#322f30 242deg,#494544 268deg,#978f87 283deg,#fffefb 301deg,#fff 335deg,#eeeae7)}
.glass::before,.glass::after{content:""}
.glass::before{inset:calc(3.8 * var(--u))}
.smoked::before{background:
  radial-gradient(ellipse 46% 43% at 25% 109%,#807569 5%,transparent 68%),
  linear-gradient(150deg,transparent 53%,#372e2414 57%,#6b5e50ba 74%,#95897d 88%),
  radial-gradient(ellipse 25% 60% at 105% 67%,#8f7e69,transparent),
  radial-gradient(ellipse 76% 44% at 67% -9%,#242225 18%,transparent 58%),
  radial-gradient(ellipse 77% 54% at 23% 10%,#534f4e,#373332 56%,transparent),
  linear-gradient(164deg,#403b39 3%,#2b2929 44%,#181819 61%,#1c1917 82%);
  box-shadow:inset 0 calc(10 * var(--u)) calc(19 * var(--u)) #12101454,inset 0 calc(-10 * var(--u)) calc(10 * var(--u)) #1d17118c,inset 0 calc(-25 * var(--u)) calc(29 * var(--u)) #ffe4c952,inset 0 0 calc(14 * var(--u)) #d8d0cb52}
.smoked::after{background:radial-gradient(ellipse 30% 13% at 43% 96%,#fffdf13b 5%,transparent 80%),radial-gradient(ellipse 77% 40% at 14% 62%,#10101170,transparent),linear-gradient(15deg,#15151700 48%,#ffffff09 49%,#ffffff00 69%),radial-gradient(ellipse 21% 13% at 27% 2%,#fbf4eb60,transparent 70%)}
.amber{opacity:0;background:conic-gradient(#cebcae,#58493a 28deg,#42352b 72deg,#513e2c 99deg,#ffdab7 116deg,#fffbf5 138deg,#c59568 166deg,#88694b 191deg,#524742 221deg,#282526 264deg,#a18b70 289deg,#fffcf4 310deg,#fff9f0 323deg,#cebcae)}
.amber::before{background:
  radial-gradient(ellipse 16% 37% at 14% 82%,#b2aca55c,transparent 52%),
  radial-gradient(ellipse 30% 34% at 33% 4%,#cba78224,transparent 66%),
  radial-gradient(ellipse 9% 24% at 56% 4%,#ffffff21,transparent),
  radial-gradient(ellipse 66% 52% at 53% 10%,#46413b 0%,#312b25 29%,transparent 71%),
  linear-gradient(165deg,#1c1918 0%,#060506 46%,#060506 70%,#1c1713);
  box-shadow:inset 0 calc(6 * var(--u)) calc(22 * var(--u)) #ffe5c12b,inset 0 calc(-18 * var(--u)) calc(30 * var(--u)) #e8d7cb57,inset calc(-10 * var(--u)) calc(-9 * var(--u)) calc(12 * var(--u)) #895e3047}
.clear{opacity:1;background:conic-gradient(#ebeaea,#8e8b8c 31deg,#8f8e8e 59deg,#b1aeae 90deg,#ffffff 114deg 172deg,#edeaea 190deg,#9f9c9c 228deg,#c0bdbc 272deg,#ffffff 304deg 344deg,#ebeaea)}
.clear::before{background:
  repeating-linear-gradient(22deg,#f9f8f803,#5a575702 .44%,transparent .8%),
  radial-gradient(ellipse 74% 75% at 22% 80%,#f4f3f3 0%,transparent 73%),
  radial-gradient(ellipse 43% 64% at 2% 55%,#e7e5e5 0%,transparent 100%),
  radial-gradient(ellipse 54% 46% at 85% 4%,#e9e8e8 0%,transparent 82%),
  linear-gradient(150deg,#dbdada,#d9d8d9 48%,#d6d6d6 72%,#e1e0e1);
  box-shadow:inset 0 calc(12 * var(--u)) calc(12 * var(--u)) #7d7c7d80,inset 0 calc(-10 * var(--u)) calc(9 * var(--u)) #a4a09fa1,inset 0 calc(-24 * var(--u)) calc(20 * var(--u)) #f8f7f7b8,inset calc(-12 * var(--u)) 0 calc(15 * var(--u)) #8c8b8a47,inset calc(15 * var(--u)) 0 calc(11 * var(--u)) #858282b8,inset calc(25 * var(--u)) 0 calc(17 * var(--u)) #f9f8f8b3}
.caustic{inset:calc(12 * var(--u));box-shadow:inset 0 0 calc(7 * var(--u)) calc(3 * var(--u)) #56525299,0 0 calc(8 * var(--u)) #f7f6f3b8;mask-image:linear-gradient(134deg,#24242688,transparent 35% 47%,black 91%);-webkit-mask-image:linear-gradient(134deg,#24242688,transparent 35% 47%,black 91%);filter:blur(calc(3 * var(--u)));opacity:.7}
.orbit{inset:calc(3 * var(--u));overflow:hidden}
.orbit svg{position:absolute;inset:0;width:100%;height:100%;display:block}
.reflection{overflow:hidden;transform-origin:50% 50%}
.reflection::before,.reflection::after{content:"";position:absolute}
.reflection::before{inset:calc(3 * var(--u));border-radius:inherit;background:radial-gradient(ellipse 54% 76% at 46% 80%,transparent 91%,#fff7ee40 95%,transparent 99%),radial-gradient(ellipse 16% 11% at 25% 3%,#fffbf55c,transparent 82%);box-shadow:inset 0 0 calc(9 * var(--u)) #ffeddacc,inset 0 0 calc(16 * var(--u)) #ffe9dc40;mask-image:linear-gradient(134deg,#000 14%,transparent 42%);-webkit-mask-image:linear-gradient(134deg,#000 14%,transparent 42%)}
.reflection::after{width:74%;height:29%;top:67%;left:31%;border-radius:17% 19% 73% 10% / 25% 42% 69% 45%;background:radial-gradient(ellipse 67% 72% at 63% 62%,transparent 52%,#fff1e51f 57%,transparent 65%),linear-gradient(171deg,#ffede13b,#fff1e006 85%);transform:translate(var(--shine-x,0%),var(--shine-y,0%)) rotate(-29deg);filter:blur(calc(1.3 * var(--u)));opacity:.5}
`;

let sheet: CSSStyleSheet | null = null;

/** Constructed stylesheets: Chrome 73, Safari 16.4. Without them the plain button is used. */
export const canPaint = typeof CSSStyleSheet !== "undefined" && "replaceSync" in CSSStyleSheet.prototype && "adoptedStyleSheets" in Document.prototype;

/** Repeatable "randomness" for the dust and the corona's rays. */
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Fixed markup without any outside input; `uid` keeps the gradient ids of several switches apart. */
function markup(uid: string): string {
  const id = (name: string) => `${name}-${uid}`;

  // Star dust: very fine, very faint.
  const r = rng(20261214);
  const dust = Array.from({ length: 64 }, () => {
    const [x, y] = [8 + r() * 224, 6 + r() * 76];
    return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${(0.18 + r() * 0.42).toFixed(2)}" opacity="${(0.12 + r() * r() * 0.7).toFixed(2)}"/>`;
  }).join("");

  // The corona: fine hairs over soft petals, longer along the sun's equator.
  const c = rng(77);
  const ray = (angle: number, d: string, fill: string) => `<path transform="rotate(${angle.toFixed(1)})" d="${d}" fill="url(#${id(fill)})"/>`;
  const equator = (angle: number, gain: number) => 1 + gain * Math.cos((angle * Math.PI) / 180 - Math.PI / 2) ** 2;
  const hair = Array.from({ length: 110 }, (_, i) => {
    const angle = (i / 110) * 360 + (c() - 0.5) * 4;
    const tip = MOON_R + (3 + c() * 9) * equator(angle, 0.85) + (i % 9 === 0 ? 6 : 0);
    const w = (0.22 + c() * 0.42).toFixed(2);
    const base = -(SUN_R - 0.6);
    return ray(angle, `M-${w} ${base} L0 ${(-tip).toFixed(1)} L${w} ${base}Z`, "hair");
  }).join("");
  const petals = Array.from({ length: 14 }, (_, i) => {
    const angle = (i / 14) * 360 + c() * 12;
    const len = (7 + c() * 8) * equator(angle, 0.9);
    const w = 2.2 + c() * 2.6;
    const base = -(SUN_R - 1);
    const bend = `${(w * 0.35).toFixed(2)} ${(-(MOON_R + len * 0.6)).toFixed(1)}`;
    return ray(angle, `M${(-w).toFixed(1)} ${base} Q-${bend} 0 ${(-(MOON_R + len)).toFixed(1)} Q${bend} ${w.toFixed(1)} ${base}Z`, "petal");
  }).join("");
  const beads = Array.from({ length: 5 }, (_, i) => `<circle data-k="bead${i}" r="${(0.35 + (i % 3) * 0.2).toFixed(2)}" fill="#fff8e6"/>`).join("");

  // The moon's face: low-contrast seas and pits, no outlines.
  const sea = (x: number, y: number, rx: number, ry: number, turn: number, o: number) =>
    `<ellipse cx="${x}" cy="${y}" rx="${rx}" ry="${ry}" transform="rotate(${turn} ${x} ${y})" fill="url(#${id("sea")})" opacity="${o}"/>`;
  const pit = (x: number, y: number, size: number, o: number) => `<circle cx="${x}" cy="${y}" r="${size}" fill="url(#${id("pit")})" opacity="${o}"/>`;
  const lunar = [
    sea(8, -5, 4.2, 3, 20, 0.9), sea(10.5, 2.5, 3.2, 2.6, -15, 0.8), sea(6.5, 7, 3.6, 2.2, 5, 0.75), sea(5, -0.5, 2.6, 2, 30, 0.6), sea(12, -2, 1.8, 1.4, 0, 0.5),
    pit(8, -10, 1.2, 0.45), pit(13, 6, 1.1, 0.4), pit(4, 9, 1.2, 0.38), pit(3.5, -6.5, 1, 0.38), pit(9.5, 0.5, 0.8, 0.3),
  ].join("");

  return `
  <div class="control"><div class="stage">
    <div class="drop"></div>
    <div class="bezel"></div>
    <div class="well">
      <div class="sat-night"></div>
      <div class="sat-day" data-k="day"></div>
      <svg class="dust" data-k="dust" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid slice" aria-hidden="true">${dust}</svg>
      <div class="shade" data-k="shade"></div>
      <div class="sheen" data-k="sheen"></div>
      <div class="halo cool" data-k="haloCool"></div>
      <div class="halo warm" data-k="haloWarm"></div>
      <div class="abs lip"></div>
    </div>
    <div class="traveler" data-k="traveler">
      <div class="lens" data-k="lens">
        <div class="glass smoked"></div>
        <div class="glass amber" data-k="amber"></div>
        <div class="glass clear" data-k="clear"></div>
        <div class="caustic" data-k="caustic"></div>
      </div>
      <div class="orbit"><svg viewBox="${-LENS_W / 2} ${-LENS_H / 2} ${LENS_W} ${LENS_H}" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
        <defs>
          <radialGradient id="${id("sun")}" cx=".42" cy=".38" r=".72"><stop offset="0" stop-color="#fffefa"/><stop offset=".55" stop-color="#fff4d6"/><stop offset=".9" stop-color="#ffe0a0"/><stop offset="1" stop-color="#f6c677"/></radialGradient>
          <radialGradient id="${id("bloom")}"><stop offset="0" stop-color="#fff6dc" stop-opacity=".95"/><stop offset=".3" stop-color="#ffeac0" stop-opacity=".42"/><stop offset=".62" stop-color="#ffdca0" stop-opacity=".12"/><stop offset="1" stop-color="#ffd088" stop-opacity="0"/></radialGradient>
          <radialGradient id="${id("aureole")}"><stop stop-color="#ffd488" stop-opacity=".05"/><stop offset=".28" stop-color="#ffce80" stop-opacity=".14"/><stop offset=".35" stop-color="#ffda94" stop-opacity=".3"/><stop offset=".39" stop-color="#ffdb9c" stop-opacity=".18"/><stop offset=".49" stop-color="#ffd688" stop-opacity=".08"/><stop offset="1" stop-color="#f0bd74" stop-opacity="0"/></radialGradient>
          <radialGradient id="${id("corona")}"><stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset=".44" stop-color="#fff" stop-opacity="1"/><stop offset=".47" stop-color="#fffaf0" stop-opacity=".85"/><stop offset=".54" stop-color="#ffeccb" stop-opacity=".42"/><stop offset=".68" stop-color="#ffd7a0" stop-opacity=".14"/><stop offset="1" stop-color="#ffc888" stop-opacity="0"/></radialGradient>
          <linearGradient id="${id("hair")}" gradientUnits="userSpaceOnUse" x1="0" y1="${-(SUN_R - 1)}" x2="0" y2="${-(MOON_R + 14)}"><stop offset="0" stop-color="#fffaf0" stop-opacity=".8"/><stop offset=".5" stop-color="#ffefd2" stop-opacity=".3"/><stop offset="1" stop-color="#ffe3b8" stop-opacity="0"/></linearGradient>
          <linearGradient id="${id("petal")}" gradientUnits="userSpaceOnUse" x1="0" y1="${-(SUN_R - 1)}" x2="0" y2="${-(MOON_R + 15)}"><stop offset="0" stop-color="#fff2d8" stop-opacity=".26"/><stop offset="1" stop-color="#ffdca8" stop-opacity="0"/></linearGradient>
          <radialGradient id="${id("flare")}"><stop stop-color="#fff"/><stop offset=".055" stop-color="#fffef3"/><stop offset=".17" stop-color="#ffe8be" stop-opacity=".62"/><stop offset=".39" stop-color="#ffdc96" stop-opacity=".21"/><stop offset="1" stop-color="#ffd081" stop-opacity="0"/></radialGradient>
          <radialGradient id="${id("dark")}" cx=".6" cy=".35" r=".8"><stop offset="0" stop-color="#2a231d"/><stop offset=".45" stop-color="#14100d"/><stop offset="1" stop-color="#070605"/></radialGradient>
          <radialGradient id="${id("lit")}" cx=".36" cy=".3" r=".95"><stop offset="0" stop-color="#fffefb"/><stop offset=".5" stop-color="#f3f1ea"/><stop offset="1" stop-color="#e6e3da"/></radialGradient>
          <radialGradient id="${id("sea")}"><stop offset="0" stop-color="#7f7a70" stop-opacity=".34"/><stop offset=".65" stop-color="#8d887c" stop-opacity=".18"/><stop offset="1" stop-color="#9a927e" stop-opacity="0"/></radialGradient>
          <radialGradient id="${id("pit")}"><stop offset="0" stop-color="#7d7562" stop-opacity=".55"/><stop offset=".6" stop-color="#8b836f" stop-opacity=".25"/><stop offset="1" stop-color="#9a927e" stop-opacity="0"/></radialGradient>
          <radialGradient id="${id("moon-halo")}"><stop offset="0" stop-color="#eef1ff" stop-opacity=".5"/><stop offset=".4" stop-color="#c7d2ff" stop-opacity=".16"/><stop offset="1" stop-color="#aebcff" stop-opacity="0"/></radialGradient>
          <linearGradient id="${id("shade")}" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="13" y2="0"><stop offset="0" stop-color="#1b1a2a" stop-opacity=".22"/><stop offset=".5" stop-color="#1b1a2a" stop-opacity=".05"/><stop offset="1" stop-color="#1b1a2a" stop-opacity="0"/></linearGradient>
          <radialGradient id="${id("flash")}"><stop offset="0" stop-color="#fff" stop-opacity=".55"/><stop offset=".25" stop-color="#fff6e4" stop-opacity=".16"/><stop offset="1" stop-color="#ffe0b0" stop-opacity="0"/></radialGradient>
          <clipPath id="${id("lit-clip")}"><path data-k="litClip" d="M0 0"/></clipPath>
        </defs>
        <circle data-k="moonHalo" r="40" fill="url(#${id("moon-halo")})" opacity="0"/>
        <g data-k="sun">
          <circle r="${SUN_R * 2.6}" fill="url(#${id("bloom")})" data-k="sunBloom"/>
          <circle r="${SUN_R}" fill="url(#${id("sun")})"/>
        </g>
        <g data-k="corona" opacity="0">
          <circle r="46" fill="url(#${id("aureole")})"/>
          <circle r="34" fill="url(#${id("corona")})"/>
          <g data-k="petals">${petals}</g>
          <g data-k="hair">${hair}</g>
          <circle r="${SUN_R + 0.15}" fill="none" stroke="#ffe2b0" stroke-width=".5" opacity=".9"/>
        </g>
        <g data-k="moon">
          <g data-k="moonRot">
            <circle data-k="darkDisk" r="${MOON_R}" fill="url(#${id("dark")})"/>
            <circle data-k="eclRim" r="${MOON_R - 0.2}" fill="none" stroke="#ffe7c4" stroke-opacity=".22" stroke-width=".4"/>
            <g data-k="lit" clip-path="url(#${id("lit-clip")})" opacity="0">
              <circle r="${MOON_R}" fill="url(#${id("lit")})"/>
              <g opacity=".45">${lunar}</g>
              <rect x="${-MOON_R}" y="${-MOON_R}" width="${MOON_R * 2}" height="${MOON_R * 2}" fill="url(#${id("shade")})"/>
              <circle r="${MOON_R - 0.25}" fill="none" stroke="#fff" stroke-opacity=".7" stroke-width=".5"/>
            </g>
          </g>
        </g>
        <g data-k="glints" opacity="0">
          <g>${beads}</g>
          <g data-k="diamond">
            <circle r="30" fill="url(#${id("flash")})"/>
            <circle r="30" fill="url(#${id("flare")})" opacity=".85"/>
            <circle r="9" fill="url(#${id("flare")})"/><circle r="2.6" fill="#fff"/><circle r="4.2" fill="#fff" opacity=".45"/>
            <ellipse rx="34" ry="1.0" fill="url(#${id("flare")})" transform="rotate(-24)"/>
            <ellipse rx="13" ry=".9" fill="url(#${id("flare")})" transform="rotate(66)" opacity=".7"/>
          </g>
        </g>
      </svg></div>
      <div class="reflection" data-k="reflection"></div>
    </div>
  </div></div>`;
}

type Layer = HTMLElement | SVGElement;
export type Scene = Record<string, Layer>;

/** Puts the switch into `host` (once) and returns its moving parts. */
export function build(host: HTMLElement, uid: string): Scene {
  const root = host.shadowRoot ?? host.attachShadow({ mode: "open" });
  if (!root.firstChild) {
    if (!sheet) (sheet = new CSSStyleSheet()).replaceSync(CSS);
    root.adoptedStyleSheets = [sheet];
    root.innerHTML = markup(uid);
  }
  return Object.fromEntries([...root.querySelectorAll<Layer>("[data-k]")].map((el) => [el.dataset.k!, el]));
}

/** `p`: 0 day → 0.5 totality → 0.62 diamond ring → 0.64–0.93 the black disc lights up as a crescent → 1 night. */
export function paint(scene: Scene, { p, speed }: Pick<EclipseMotion, "p" | "speed">): void {
  const f = (x: number) => x.toFixed(2);
  const attr = (layer: string, name: string, value: string) => scene[layer].setAttribute(name, value);
  const fade = (layer: string, value: number) => (scene[layer].style.opacity = value.toFixed(3));
  const move = (layer: string, value: string) => (scene[layer].style.transform = value);

  const before = p < 0.5;
  const offset = moonOffset(p);
  const cover = before ? coverage(offset) : 1;
  const totality = before ? smooth(0.93, 1, cover) : 1;
  const firstDiamond = before ? smooth(0.7, 0.96, cover) * (1 - smooth(0.985, 1, cover)) : 0;
  const flash = Math.exp(-(((p - 0.615) / 0.028) ** 2));
  const dark = before ? cover ** 3 : 1 - smooth(0.6, 0.78, p);
  const night = smooth(0.28, 0.72, p);
  const bloom = smooth(0.42, 0.58, p) * totality;
  const collapse = smooth(0.63, 0.8, p);
  const grow = smooth(0.62, 0.86, p);
  const sun = before ? 1 : 1 - smooth(0.5, 0.56, p);
  const halo = smooth(0.74, 0.98, p);

  // The lens: where it is, and a slight stretch with speed.
  const stretch = Math.min(1, Math.abs(speed) / 0.8);
  const lens = `scale(${(1 + 0.035 * stretch).toFixed(4)},${(1 + 0.012 * stretch).toFixed(4)})`;
  move("traveler", `translate3d(${(((p - 0.5) * TRAVEL) / LENS_W * 100).toFixed(3)}%,0,0)`);
  move("lens", lens);
  move("reflection", lens);
  scene.reflection.style.setProperty("--shine-x", `${f((1 - p) * 20)}%`);
  scene.reflection.style.setProperty("--shine-y", `${f(p * 14)}%`);
  fade("clear", (1 - smooth(0.1, 0.42, p)) * (1 - 0.45 * halo));
  fade("amber", smooth(0, 0.28, p) * (1 - smooth(0.66, 0.9, p)));
  fade("caustic", 0.35 + 0.4 * night);

  // The track: day and night satin cross-fade; totality darkens it; the light follows the lens.
  fade("day", 1 - night);
  fade("dust", smooth(0.62, 0.98, p));
  fade("shade", 0.94 * dark);
  move("sheen", `translateX(${f((p - 0.5) * -26)}%)`);
  const shift = `translateX(${(((p - 0.5) * TRAVEL) / (0.62 * W) * 100).toFixed(2)}%)`;
  move("haloWarm", shift);
  move("haloCool", shift);
  fade("haloWarm", Math.max((1 - 0.92 * cover) * sun * 0.78 * (1 - 0.5 * night), firstDiamond * 0.55, flash * 0.1));
  fade("haloCool", smooth(0.72, 1, p) * 0.95);

  // Sun and corona.
  attr("sun", "opacity", f(sun));
  attr("sunBloom", "opacity", f(1 - 0.95 * cover));
  attr("corona", "transform", `scale(${f(0.86 + 0.26 * bloom - 0.5 * collapse)})`);
  attr("corona", "opacity", f(totality * (1 - collapse ** 0.8)));
  attr("petals", "transform", `rotate(${f(p * 24)}) scale(${f(0.9 + 0.12 * totality)})`);
  attr("hair", "transform", `rotate(${f(-p * 14)}) scale(${f(0.82 + 0.2 * totality)})`);

  // One disc all the way: it covers the sun, then grows and is lit from its lower left edge.
  const angle = 118 + 8 * smooth(0.62, 0.97, p);
  attr("moon", "transform", `translate(${f(offset + 2.6 * grow)} ${f(-2.6 * grow)})`);
  attr("moonRot", "transform", `rotate(${f(angle)}) scale(${(1 + (NIGHT_MOON_R / MOON_R - 1) * grow).toFixed(3)})`);
  attr("darkDisk", "opacity", f(1 - smooth(0.71, 0.82, p)));
  attr("eclRim", "opacity", f(1 - grow));
  const cut = 0.84 * MOON_R * smooth(0.64, 0.93, p);
  const x = f(-cut / 2);
  const y = f(Math.sqrt(Math.max(0, MOON_R ** 2 - cut ** 2 / 4)));
  attr("litClip", "d", `M${x} -${y}A${MOON_R} ${MOON_R} 0 1 1 ${x} ${y}A${MOON_R} ${MOON_R} 0 0 0 ${x} -${y}Z`);
  attr("lit", "opacity", f(smooth(0.62, 0.7, p)));
  const lit = (angle * Math.PI) / 180;
  attr("moonHalo", "transform", `translate(${f(Math.cos(lit) * 3)} ${f(Math.sin(lit) * 3)})`);
  attr("moonHalo", "opacity", f(halo));

  // Diamond ring and Baily's beads, where the sun's edge disappears and where the moon lights up.
  const glint = Math.max(firstDiamond, flash);
  const edge = before ? 0 : lit;
  const rim = before ? SUN_R : MOON_R;
  attr("glints", "opacity", f(Math.min(1, glint * 1.3)));
  const gx = Math.cos(edge) * (rim - 0.9) + (before ? 0 : 2.6 * grow);
  const gy = Math.sin(edge) * (rim - 0.9) - (before ? 0.4 : 2.6 * grow);
  attr("diamond", "transform", `translate(${f(gx)} ${f(gy)}) scale(${f(before ? 0.7 + 0.5 * firstDiamond : 0.7 + 1.5 * flash)})`);
  for (let i = 0; i < 5; i++) {
    const a = edge + (i - 2) * 0.2 + (i % 2 ? 0.03 : -0.02);
    attr(`bead${i}`, "cx", f(Math.cos(a) * (rim + 0.05)));
    attr(`bead${i}`, "cy", f(Math.sin(a) * (rim + 0.05)));
    attr(`bead${i}`, "opacity", f(clamp(glint * 1.7 - Math.abs(i - 2) * 0.14)));
  }
}
