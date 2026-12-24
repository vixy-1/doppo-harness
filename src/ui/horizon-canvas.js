"use strict";

/**
 * doppo — Multi-pass WebGL2 Oklab Mesh-Node Atmospheric Renderer (v6)
 * Renders a restrained, deeply defocused abstract nocturnal light field using
 * perceptually uniform Oklab blending over distance-attenuated radial light
 * pools (no uniform horizontal stripes, no figurative clouds/ridges/water):
 *  - Obsidian ground (#0a0b07) covering top 0–28% and middle-lower 55–74%
 *  - Left-to-center weighted petrol-teal (#013147–#033045 at ~38%) melting
 *    through Oklab into burnt-orange afterglow (#6f3704 / #622c02 at 46–49%),
 *    radially decaying to ~1/3 brightness toward the right edge and to #0a0b07 by 55%
 *  - Center-right weighted cobalt bloom rising from ~76–80% to ~#1a307b at the bottom
 * Uses an 8% overscanned offscreen pipeline so heavy optical bokeh never leaks
 * bright edge artifacts at viewport borders.
 *
 * Zero external dependencies. Automatically pauses in hidden tabs, non-horizon
 * themes, custom wallpapers, and `prefers-reduced-motion: reduce`.
 */
(() => {
  const VERT_SRC = `#version 300 es
    precision highp float;
    const vec2 POS[3] = vec2[3](
      vec2(-1.0, -1.0),
      vec2( 3.0, -1.0),
      vec2(-1.0,  3.0)
    );
    out vec2 vUv;
    void main() {
      vec2 p = POS[gl_VertexID];
      vUv = p * 0.5 + 0.5;
      gl_Position = vec4(p, 0.0, 1.0);
    }
  `;

  // Pass 1: Overscanned Oklab radial mesh-gradient light field (horizon band + bottom cobalt pool).
  // Renders 16% wider/taller (8% overscan per side) so Pass 2..4 blur kernels stay strictly inside
  // valid image data and never produce bright edge clamping artifacts.
  const SCENE_FRAG_SRC = `#version 300 es
    precision highp float;
    in vec2 vUv;
    out vec4 outColor;

    uniform float uTime;
    uniform vec2 uResolution;
    uniform float uCenterX;

    const float OVERSCAN = 1.16;

    float sq(float x) { return x * x; }

    vec3 srgbToLinear(vec3 c) {
      return pow(max(c, vec3(0.0)), vec3(2.2));
    }

    vec3 linearToOklab(vec3 c) {
      float l = 0.4122214708 * c.r + 0.5363325363 * c.g + 0.0514459929 * c.b;
      float m = 0.2119034982 * c.r + 0.6806995451 * c.g + 0.1073969566 * c.b;
      float s = 0.0883024619 * c.r + 0.2817188376 * c.g + 0.6299787005 * c.b;
      float l_ = pow(max(l, 0.0), 1.0 / 3.0);
      float m_ = pow(max(m, 0.0), 1.0 / 3.0);
      float s_ = pow(max(s, 0.0), 1.0 / 3.0);
      return vec3(
        0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
        1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
        0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_
      );
    }

    vec3 oklabToLinear(vec3 lab) {
      float l_ = lab.x + 0.3963377774 * lab.y + 0.2158037573 * lab.z;
      float m_ = lab.x - 0.1055613458 * lab.y - 0.0638541728 * lab.z;
      float s_ = lab.x - 0.0894841775 * lab.y - 1.2914855480 * lab.z;
      float l = l_ * l_ * l_;
      float m = m_ * m_ * m_;
      float s = s_ * s_ * s_;
      return max(vec3(
         4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
        -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
        -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s
      ), vec3(0.0));
    }

    // Distance-attenuated anisotropic Gaussian radial pool
    float radialNode(vec2 p, vec2 center, vec2 radii) {
      vec2 d = (p - center) / radii;
      return exp(-dot(d, d));
    }

    void main() {
      // Map overscanned texture coordinates back to viewport coordinates [0..1] (extending to -0.08..1.08)
      vec2 uv = (vUv - 0.5) * OVERSCAN + 0.5;
      float aspect = uResolution.x / max(uResolution.y, 1.0);

      // Preserve left-to-right radial falloff cleanly across both portrait (0.815) and landscape (1.6+) viewports.
      // Shift slightly with workspace center on wide screens so the composition still balances the shell.
      float centerBias = (uCenterX - 0.5) * 0.45;
      float xNorm = uv.x - centerBias;
      // On wide screens, gently narrow relative horizontal spread slightly so light stays a pool, never a flat stripe.
      float hScale = mix(1.0, 0.88, clamp((aspect - 0.85) / 0.9, 0.0, 1.0));

      float breath = 1.0 + 0.015 * sin(uTime * 0.20);
      float driftY = 0.002 * sin(uTime * 0.14);
      vec2 p = vec2(xNorm, uv.y + driftY);

      // Reference palette converted to Oklab for mud-free perceptual mixing
      vec3 labBase   = linearToOklab(srgbToLinear(vec3(10.0, 11.0,  7.0) / 255.0)); // #0a0b07
      vec3 labTeal   = linearToOklab(srgbToLinear(vec3( 0.0, 50.0, 72.0) / 255.0)); // #003248 (y=38% pure deep petrol)
      vec3 labMist   = linearToOklab(srgbToLinear(vec3(26.0, 62.0, 70.0) / 255.0)); // #1a3e46 (y=42% slate-teal mist)
      vec3 labOlive  = linearToOklab(srgbToLinear(vec3(74.0, 68.0, 50.0) / 255.0)); // #4a4432 (y=45% warm dusk bridge)
      vec3 labAmber  = linearToOklab(srgbToLinear(vec3(128.0, 64.0,  4.0) / 255.0)); // #804004 (y=47% luminous dark orange)
      vec3 labEmber  = linearToOklab(srgbToLinear(vec3(120.0, 48.0,  1.0) / 255.0)); // #783001 (y=49% deep burnt orange)
      vec3 labCobalt = linearToOklab(srgbToLinear(vec3( 26.0, 49.0, 125.0) / 255.0)); // #1a317d (y=98% bottom royal blue)
      vec3 labIndigo = linearToOklab(srgbToLinear(vec3( 22.0, 41.0, 102.0) / 255.0)); // #162966 (y=82-88% rising right pool)

      // --- Zone 1: Left-to-center anchored horizon light pools (screen height 30–52%, uv.y 0.70..0.48) ---
      // Peaks around x=0.18..0.34, radially decaying to ~1/3 brightness at x=0.95 and organically into #0a0b07 by y=55%.
      float tealMask = smoothstep(0.515, 0.585, p.y);
      float wTealMain = radialNode(p, vec2(0.16, 0.620), vec2(0.54 * hScale, 0.088)) * tealMask;
      float wTealMid  = radialNode(p, vec2(0.38, 0.614), vec2(0.38 * hScale, 0.072)) * tealMask * 0.28;
      float wTeal = clamp((wTealMain + wTealMid) * breath, 0.0, 1.0);

      // Luminous misty transition at y=42% (uv.y=0.58) and warm golden-olive bridge at y=45% (uv.y=0.55)
      float wMist  = radialNode(p, vec2(0.19, 0.576), vec2(0.49 * hScale, 0.030)) * 0.76 * breath;
      float wOlive = radialNode(p, vec2(0.24, 0.550), vec2(0.47 * hScale, 0.025)) * 0.86 * breath;

      // Burnt-orange pool peaking at 47% (uv.y=0.526) on left-center (x=0.22..0.35), soft drop at far-left edge (x=0.05)
      // and radial decay to ~1/3 brightness at right edge (x=0.95). No flat horizontal scissor at the bottom!
      float leftSoftCut = smoothstep(-0.04, 0.17, p.x);
      float dyA = p.y - 0.525;
      float ryA = dyA > 0.0 ? 0.023 : 0.024;
      float wAmberCore = exp(-(sq((p.x - 0.25) / (0.43 * hScale)) + sq(dyA / ryA)));
      float wAmberMid  = exp(-(sq((p.x - 0.45) / (0.38 * hScale)) + sq(dyA / (ryA * 0.92)))) * 0.24;
      float wAmber = clamp((wAmberCore + wAmberMid) * (0.40 + 0.60 * leftSoftCut) * breath, 0.0, 1.0);

      // Pure burnt-orange heart at 48–49% (uv.y=0.511), fading organically via radial Gaussian to #0a0b07 by 55% (uv.y=0.45)
      float dyE = p.y - 0.511;
      float ryE = dyE > 0.0 ? 0.017 : 0.019;
      float wEmber = clamp(
        (exp(-(sq((p.x - 0.26) / (0.40 * hScale)) + sq(dyE / ryE))) +
         exp(-(sq((p.x - 0.44) / (0.34 * hScale)) + sq(dyE / (ryE * 0.92)))) * 0.20) *
        (0.24 + 0.76 * leftSoftCut) * breath,
        0.0, 1.0
      );

      // Perceptually uniform Oklab layering for Zone 1
      vec3 lab = mix(labBase, labTeal, wTeal);
      lab = mix(lab, labMist, clamp(wMist, 0.0, 0.80));
      lab = mix(lab, labOlive, clamp(wOlive, 0.0, 0.88));
      lab = mix(lab, labAmber, clamp(wAmber * 0.96, 0.0, 1.0));
      lab = mix(lab, labEmber, clamp(wEmber * 0.92, 0.0, 1.0));

      // --- Zone 2: Center-right weighted bottom cobalt bloom (rising softly from ~76–80% down to 100%, uv.y 0.24..0.00) ---
      // Leaves far-left bottom dark (#0c1017), pools warmly on right-center (x=0.52..0.82) around/above composer.
      float bloomVerticalGate = smoothstep(0.36, 0.04, uv.y);
      float rightBiasGate = smoothstep(0.02, 0.24, p.x);
      float wBloomBottom = radialNode(p, vec2(0.55, 0.02), vec2(0.35 * hScale, 0.138)) * bloomVerticalGate;
      float wBloomRight  = radialNode(p, vec2(0.79, 0.14), vec2(0.27 * hScale, 0.142)) * smoothstep(0.36, 0.07, uv.y);
      float wBloomMid    = radialNode(p, vec2(0.37, 0.10), vec2(0.23 * hScale, 0.115)) * bloomVerticalGate * 0.62;
      float wBloom = clamp((wBloomBottom * 0.96 + wBloomRight * 0.84 + wBloomMid) * (0.12 + 0.88 * rightBiasGate) * breath, 0.0, 1.0);
      float wHalo  = clamp(radialNode(p, vec2(0.68, 0.16), vec2(0.42 * hScale, 0.175)) * smoothstep(0.38, 0.08, uv.y) * (0.10 + 0.90 * rightBiasGate) * 0.64, 0.0, 1.0);

      lab = mix(lab, labIndigo, wHalo);
      lab = mix(lab, labCobalt, wBloom);

      // Output linear HDR light for physically smooth multi-pass bokeh in Passes 2–4
      vec3 linearCol = oklabToLinear(lab);
      outColor = vec4(max(linearCol, vec3(0.0)), 1.0);
    }
  `;

  // Pass 2..4: Wide 9-tap circular bokeh kernel over the overscanned FBO
  const BLUR_FRAG_SRC = `#version 300 es
    precision highp float;
    in vec2 vUv;
    out vec4 outColor;

    uniform sampler2D uTex;
    uniform vec2 uTexel;
    uniform vec2 uRadius;

    void main() {
      vec2 o = uTexel * uRadius;
      vec3 sum = texture(uTex, vUv).rgb * 0.20;
      sum += texture(uTex, vUv + vec2( o.x,  o.y)).rgb * 0.11;
      sum += texture(uTex, vUv + vec2(-o.x,  o.y)).rgb * 0.11;
      sum += texture(uTex, vUv + vec2( o.x, -o.y)).rgb * 0.11;
      sum += texture(uTex, vUv + vec2(-o.x, -o.y)).rgb * 0.11;
      sum += texture(uTex, vUv + vec2( o.x * 1.65, 0.0)).rgb * 0.09;
      sum += texture(uTex, vUv + vec2(-o.x * 1.65, 0.0)).rgb * 0.09;
      sum += texture(uTex, vUv + vec2(0.0,  o.y * 1.55)).rgb * 0.09;
      sum += texture(uTex, vUv + vec2(0.0, -o.y * 1.55)).rgb * 0.09;
      outColor = vec4(sum, 1.0);
    }
  `;

  // Pass 5: Crop overscanned blurred light back to exact viewport, apply sRGB gamma + triangular IGN dither
  const COMPOSITE_FRAG_SRC = `#version 300 es
    precision highp float;
    in vec2 vUv;
    out vec4 outColor;

    uniform sampler2D uBokehTex;
    uniform vec2 uResolution;
    uniform float uCenterX;
    uniform float uTime;

    const float OVERSCAN = 1.16;

    float ign(vec2 fragCoord) {
      vec3 magic = vec3(0.06711056, 0.00583715, 52.9829189);
      return fract(magic.z * fract(dot(fragCoord, magic.xy)));
    }

    void main() {
      // Crop inner viewport out of the overscanned bokeh buffer (zero border clamping artifacts)
      vec2 sampleUv = (vUv - 0.5) / OVERSCAN + 0.5;
      vec3 hdr = texture(uBokehTex, sampleUv).rgb;

      // Exact obsidian floor #0a0b07 (prevents 8-bit FBO quantization drift on GPUs without float FBO)
      vec3 floorLinear = vec3(0.00080, 0.00099, 0.00037);
      hdr = max(hdr, floorLinear);

      vec3 srgb = pow(max(hdr, vec3(0.0)), vec3(1.0 / 2.2));

      // Per-pixel triangular IGN dithering to eliminate 8-bit banding completely
      float n1 = ign(gl_FragCoord.xy);
      float n2 = ign(gl_FragCoord.xy + vec2(37.0, 17.0));
      srgb += ((n1 + n2) - 1.0) * (1.25 / 255.0);

      outColor = vec4(clamp(srgb, 0.0, 1.0), 1.0);
    }
  `;

  function compileShader(gl, type, src) {
    const sh = gl.createShader(type);
    if (!sh) return null;
    gl.shaderSource(sh, src);
    gl.compileShader(sh);
    if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
      gl.deleteShader(sh);
      return null;
    }
    return sh;
  }

  function linkProgram(gl, vertSrc, fragSrc) {
    const vs = compileShader(gl, gl.VERTEX_SHADER, vertSrc);
    const fs = compileShader(gl, gl.FRAGMENT_SHADER, fragSrc);
    if (!vs || !fs) {
      if (vs) gl.deleteShader(vs);
      if (fs) gl.deleteShader(fs);
      return null;
    }
    const prog = gl.createProgram();
    if (!prog) {
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      return null;
    }
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    return { prog, vs, fs };
  }

  function finalizeProgram(gl, linked) {
    if (!linked) return null;
    const { prog, vs, fs } = linked;
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
      gl.deleteProgram(prog);
      return null;
    }
    return prog;
  }

  function createFbo(gl, width, height, useFloat) {
    const tex = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);

    const internalFormat = useFloat ? gl.RGBA16F : gl.RGBA8;
    const type = useFloat ? gl.HALF_FLOAT : gl.UNSIGNED_BYTE;
    gl.texImage2D(gl.TEXTURE_2D, 0, internalFormat, width, height, 0, gl.RGBA, type, null);

    const fb = gl.createFramebuffer();
    gl.bindFramebuffer(gl.FRAMEBUFFER, fb);
    gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);
    const ok = gl.checkFramebufferStatus(gl.FRAMEBUFFER) === gl.FRAMEBUFFER_COMPLETE;
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    gl.bindTexture(gl.TEXTURE_2D, null);

    if (!ok) {
      gl.deleteFramebuffer(fb);
      gl.deleteTexture(tex);
      return null;
    }
    return { fb, tex, width, height };
  }

  function destroyFbo(gl, target) {
    if (!target) return;
    gl.deleteFramebuffer(target.fb);
    gl.deleteTexture(target.tex);
  }

  function whenIdle(fn) {
    const afterLoad = () => {
      const run = () => {
        if (typeof requestIdleCallback === "function") {
          requestIdleCallback(() => fn(), { timeout: 1200 });
        } else {
          setTimeout(fn, 180);
        }
      };
      if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(() => requestAnimationFrame(run));
      } else {
        setTimeout(run, 0);
      }
    };
    if (document.readyState === "complete") afterLoad();
    else window.addEventListener("load", afterLoad, { once: true });
  }

  // The single active teardown for the currently-running horizon instance.
  // `webglcontextrestored` must run it BEFORE re-initializing so listeners,
  // observers and animation frames never stack up across context cycles.
  let activeCleanup = null;

  function runActiveCleanup() {
    const cleanup = activeCleanup;
    activeCleanup = null;
    if (typeof cleanup === "function") cleanup();
  }

  async function initHorizonCanvas() {
    const canvas = document.getElementById("horizonCanvas");
    if (!canvas) return;

    const gl = canvas.getContext("webgl2", {
      alpha: false,
      antialias: false,
      depth: false,
      stencil: false,
      powerPreference: "low-power",
      preserveDrawingBuffer: false,
    });
    if (!gl) {
      document.documentElement.dataset.horizonGl = "fallback";
      return;
    }
    // Set by the `webglcontextlost` handler; while true neither `tick` nor
    // `syncAndDraw` may re-schedule a RAF on the dead context.
    let contextLost = false;

    // Link shader programs without freezing the UI thread when the driver
    // supports asynchronous program completion (Chrome/ANGLE do on D3D11).
    const parallelExt = gl.getExtension("KHR_parallel_shader_compile");
    const linked = [
      linkProgram(gl, VERT_SRC, SCENE_FRAG_SRC),
      linkProgram(gl, VERT_SRC, BLUR_FRAG_SRC),
      linkProgram(gl, VERT_SRC, COMPOSITE_FRAG_SRC),
    ];
    if (linked.some((p) => !p)) {
      for (const p of linked) {
        if (p) {
          gl.deleteShader(p.vs);
          gl.deleteShader(p.fs);
          gl.deleteProgram(p.prog);
        }
      }
      document.documentElement.dataset.horizonGl = "fallback";
      return;
    }
    if (parallelExt) {
      const done = (p) =>
        gl.getProgramParameter(p.prog, parallelExt.COMPLETION_STATUS_KHR) === true;
      while (!gl.isContextLost() && !linked.every(done)) {
        await new Promise((resolve) => setTimeout(resolve, 24));
      }
      if (gl.isContextLost()) {
        // The context died mid-compile: fall back to the CSS horizon cleanly
        // instead of finalizing programs on a dead GL context.
        document.documentElement.dataset.horizonGl = "fallback";
        return;
      }
    }
    const [sceneProg, blurProg, compProg] = linked.map((p) => finalizeProgram(gl, p));
    if (!sceneProg || !blurProg || !compProg) {
      for (const prog of [sceneProg, blurProg, compProg]) {
        if (prog) gl.deleteProgram(prog);
      }
      document.documentElement.dataset.horizonGl = "fallback";
      return;
    }

    const hasFloatFbo = Boolean(
      gl.getExtension("EXT_color_buffer_float") ||
        gl.getExtension("EXT_color_buffer_half_float"),
    );
    const vao = gl.createVertexArray();
    gl.bindVertexArray(vao);

    const uScene = {
      time: gl.getUniformLocation(sceneProg, "uTime"),
      res: gl.getUniformLocation(sceneProg, "uResolution"),
      centerX: gl.getUniformLocation(sceneProg, "uCenterX"),
    };
    const uBlur = {
      tex: gl.getUniformLocation(blurProg, "uTex"),
      texel: gl.getUniformLocation(blurProg, "uTexel"),
      radius: gl.getUniformLocation(blurProg, "uRadius"),
    };
    const uComp = {
      bokehTex: gl.getUniformLocation(compProg, "uBokehTex"),
      res: gl.getUniformLocation(compProg, "uResolution"),
      centerX: gl.getUniformLocation(compProg, "uCenterX"),
      time: gl.getUniformLocation(compProg, "uTime"),
    };

    let fboSharp = null;
    let fboPing = null;
    let fboPong = null;
    let width = 1;
    let height = 1;
    let halfW = 1;
    let halfH = 1;
    let useFloat = hasFloatFbo;

    function rebuildTargets() {
      // The background is heavily defocused, so 1x resolution is visually
      // indistinguishable from 1.5x while cutting fill-rate by >2x on HiDPI.
      const dpr = Math.min(window.devicePixelRatio || 1, 1);
      const nextW = Math.max(2, Math.round(window.innerWidth * dpr));
      const nextH = Math.max(2, Math.round(window.innerHeight * dpr));
      if (nextW === width && nextH === height && fboSharp && fboPing && fboPong) {
        return;
      }
      width = nextW;
      height = nextH;
      canvas.width = width;
      canvas.height = height;

      // The scene is defocused and bokeh-blurred, so a 0.4x render target is
      // visually equivalent while saving ~36% fill-rate vs half-res.
      halfW = Math.max(2, Math.round(width * 0.4));
      halfH = Math.max(2, Math.round(height * 0.4));

      destroyFbo(gl, fboSharp);
      destroyFbo(gl, fboPing);
      destroyFbo(gl, fboPong);

      fboSharp = createFbo(gl, halfW, halfH, useFloat);
      fboPing = createFbo(gl, halfW, halfH, useFloat);
      fboPong = createFbo(gl, halfW, halfH, useFloat);

      if ((!fboSharp || !fboPing || !fboPong) && useFloat) {
        useFloat = false;
        destroyFbo(gl, fboSharp);
        destroyFbo(gl, fboPing);
        destroyFbo(gl, fboPong);
        fboSharp = createFbo(gl, halfW, halfH, false);
        fboPing = createFbo(gl, halfW, halfH, false);
        fboPong = createFbo(gl, halfW, halfH, false);
      }
    }

    const reducedMotionMq = window.matchMedia("(prefers-reduced-motion: reduce)");
    let targetCenterX = 0.5;
    let currentCenterX = 0.5;

    function measureWorkspaceCenter() {
      const ws = document.querySelector(".workspace");
      const vw = Math.max(1, window.innerWidth);
      if (!ws) {
        targetCenterX = 0.5;
        return;
      }
      const rect = ws.getBoundingClientRect();
      if (rect.width < 10) {
        targetCenterX = 0.5;
        return;
      }
      targetCenterX = Math.max(0.15, Math.min(0.85, (rect.left + rect.width * 0.5) / vw));
    }

    function detectCustomWallpaper() {
      try {
        const v = getComputedStyle(document.documentElement)
          .getPropertyValue("--app-bg-image")
          .trim();
        return Boolean(v && v !== "none");
      } catch {
        return false;
      }
    }

    // Cached environment state: reading getComputedStyle every animation frame
    // forced a full style recalculation and made the idle UI surface sluggish.
    let customWallpaper = false;
    let windowFocused = typeof document.hasFocus === "function" ? document.hasFocus() : true;

    function isHorizonTheme() {
      const t = document.documentElement.dataset.theme;
      if (t && t !== "horizon-night") return false;
      return !customWallpaper;
    }

    function renderFrame(timeSec) {
      if (!fboSharp || !fboPing || !fboPong) return;
      gl.bindVertexArray(vao);

      // Pass 1: HDR twilight scene into fboSharp (half-res)
      gl.bindFramebuffer(gl.FRAMEBUFFER, fboSharp.fb);
      gl.viewport(0, 0, halfW, halfH);
      gl.useProgram(sceneProg);
      gl.uniform1f(uScene.time, timeSec);
      gl.uniform2f(uScene.res, halfW, halfH);
      gl.uniform1f(uScene.centerX, currentCenterX);
      gl.drawArrays(gl.TRIANGLES, 0, 3);

      // Pass 2..4: Overscanned 3-stage optical bokeh over the Oklab mesh-gradient field
      gl.useProgram(blurProg);
      gl.uniform2f(uBlur.texel, 1.0 / halfW, 1.0 / halfH);
      gl.uniform1i(uBlur.tex, 0);
      gl.activeTexture(gl.TEXTURE0);

      // Scale blur radii proportionally to half-res height so visual softness is consistent on 1080p/1440p/4K
      const scale = Math.max(0.75, halfH / 360.0);

      gl.bindFramebuffer(gl.FRAMEBUFFER, fboPing.fb);
      gl.bindTexture(gl.TEXTURE_2D, fboSharp.tex);
      gl.uniform2f(uBlur.radius, 2.4 * scale, 1.3 * scale);
      gl.drawArrays(gl.TRIANGLES, 0, 3);

      gl.bindFramebuffer(gl.FRAMEBUFFER, fboPong.fb);
      gl.bindTexture(gl.TEXTURE_2D, fboPing.tex);
      gl.uniform2f(uBlur.radius, 4.8 * scale, 2.7 * scale);
      gl.drawArrays(gl.TRIANGLES, 0, 3);

      gl.bindFramebuffer(gl.FRAMEBUFFER, fboPing.fb);
      gl.bindTexture(gl.TEXTURE_2D, fboPong.tex);
      gl.uniform2f(uBlur.radius, 8.0 * scale, 4.5 * scale);
      gl.drawArrays(gl.TRIANGLES, 0, 3);

      // Pass 5: Full-res obsidian ground + melted horizon band + bottom cobalt bloom + IGN dither
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      gl.viewport(0, 0, width, height);
      gl.useProgram(compProg);
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, fboPing.tex);
      gl.uniform1i(uComp.bokehTex, 0);
      gl.uniform2f(uComp.res, width, height);
      gl.uniform1f(uComp.centerX, currentCenterX);
      gl.uniform1f(uComp.time, timeSec);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }

    let rafId = 0;
    let lastDrawMs = 0;
    let syncRafId = 0;
    const startMs = performance.now();
    // Clouds/waves drift imperceptibly slowly; 10fps cuts GPU fill-rate and
    // compositor cost to a third of the original 30fps with no visible change.
    const FRAME_INTERVAL_MS = 100;

    function stopLoop() {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    }

    function canAnimate() {
      return !document.hidden && windowFocused && !reducedMotionMq.matches && isHorizonTheme();
    }

    function tick(nowMs) {
      rafId = 0;
      if (contextLost) return;
      if (document.hidden || !isHorizonTheme() || !windowFocused) return;

      const delta = nowMs - lastDrawMs;
      const centerDiff = Math.abs(targetCenterX - currentCenterX);
      if (delta >= FRAME_INTERVAL_MS || centerDiff > 0.001) {
        lastDrawMs = nowMs;
        currentCenterX += (targetCenterX - currentCenterX) * 0.18;
        if (Math.abs(targetCenterX - currentCenterX) < 0.0005) {
          currentCenterX = targetCenterX;
        }
        renderFrame((nowMs - startMs) * 0.001);
      }

      if (windowFocused && !reducedMotionMq.matches) {
        rafId = requestAnimationFrame(tick);
      }
    }

    function syncAndDraw() {
      if (contextLost) return;
      if (!document.hidden && typeof document.hasFocus === "function") {
        windowFocused = document.hasFocus();
      }
      customWallpaper = detectCustomWallpaper();
      if (!isHorizonTheme()) {
        stopLoop();
        if (customWallpaper) {
          document.documentElement.dataset.horizonGl = "wallpaper";
        }
        return;
      }
      document.documentElement.dataset.horizonGl = "active";
      rebuildTargets();
      measureWorkspaceCenter();
      if (reducedMotionMq.matches) {
        currentCenterX = targetCenterX;
        renderFrame(4.2);
        stopLoop();
        return;
      }
      if (!rafId && canAnimate()) {
        lastDrawMs = 0;
        rafId = requestAnimationFrame(tick);
      } else if (!rafId) {
        // Paused (unfocused/hidden): draw one fresh frame for the new geometry.
        currentCenterX = targetCenterX;
        renderFrame((performance.now() - startMs) * 0.001);
      }
    }

    function requestSync() {
      if (contextLost) return;
      if (syncRafId) return;
      syncRafId = requestAnimationFrame(() => {
        syncRafId = 0;
        syncAndDraw();
      });
    }

    const onWindowResize = () => requestSync();
    const onWindowFocus = () => {
      windowFocused = true;
      requestSync();
    };
    const onWindowBlur = () => {
      windowFocused = false;
      stopLoop();
    };
    const onVisibilityChange = () => {
      if (document.hidden) stopLoop();
      else requestSync();
    };
    const onReducedMotionChange = () => requestSync();

    window.addEventListener("resize", onWindowResize, { passive: true });
    window.addEventListener("focus", onWindowFocus);
    window.addEventListener("blur", onWindowBlur);
    document.addEventListener("visibilitychange", onVisibilityChange);
    reducedMotionMq.addEventListener("change", onReducedMotionChange);

    let resizeObs = null;
    const wsEl = document.querySelector(".workspace");
    if (wsEl && typeof ResizeObserver === "function") {
      resizeObs = new ResizeObserver(() => {
        if (contextLost) return;
        measureWorkspaceCenter();
        if (!rafId && canAnimate()) {
          requestSync();
        } else if (!rafId && isHorizonTheme()) {
          renderFrame((performance.now() - startMs) * 0.001);
        }
      });
      resizeObs.observe(wsEl);
    }

    const customCssEl = document.getElementById("user-custom-css");
    const onCustomCssLoad = () => requestSync();
    if (customCssEl) {
      customCssEl.addEventListener("load", onCustomCssLoad);
    }

    const themeObs = new MutationObserver(() => requestSync());
    themeObs.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });

    function cancelSyncRaf() {
      if (syncRafId) {
        cancelAnimationFrame(syncRafId);
        syncRafId = 0;
      }
    }

    const onContextLost = (e) => {
      e.preventDefault();
      contextLost = true;
      // Cancel BOTH loops so neither tick nor syncAndDraw can re-schedule a
      // RAF while the context is lost.
      stopLoop();
      cancelSyncRaf();
      document.documentElement.dataset.horizonGl = "fallback";
    };
    const onContextRestored = () => {
      delete document.documentElement.dataset.horizonGl;
      // Tear down the previous instance's listeners/observers/RAF ids BEFORE
      // re-initializing, otherwise every restore cycle stacks duplicates.
      runActiveCleanup();
      void initHorizonCanvas();
    };
    canvas.addEventListener("webglcontextlost", onContextLost);
    canvas.addEventListener("webglcontextrestored", onContextRestored);

    // Single teardown for this instance: cancels both RAF ids, disconnects
    // every observer, removes every listener registered above, and frees the
    // GL resources while the context is still usable.
    function cleanupHorizonCanvas() {
      contextLost = true;
      stopLoop();
      cancelSyncRaf();
      try {
        themeObs.disconnect();
      } catch {
        // observer already disconnected
      }
      if (resizeObs) {
        try {
          resizeObs.disconnect();
        } catch {
          // observer already disconnected
        }
      }
      window.removeEventListener("resize", onWindowResize);
      window.removeEventListener("focus", onWindowFocus);
      window.removeEventListener("blur", onWindowBlur);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      try {
        reducedMotionMq.removeEventListener("change", onReducedMotionChange);
      } catch {
        // matchMedia listener removal is best-effort
      }
      if (customCssEl) customCssEl.removeEventListener("load", onCustomCssLoad);
      canvas.removeEventListener("webglcontextlost", onContextLost);
      canvas.removeEventListener("webglcontextrestored", onContextRestored);
      if (!gl.isContextLost()) {
        try {
          destroyFbo(gl, fboSharp);
          destroyFbo(gl, fboPing);
          destroyFbo(gl, fboPong);
          if (vao) gl.deleteVertexArray(vao);
          gl.deleteProgram(sceneProg);
          gl.deleteProgram(blurProg);
          gl.deleteProgram(compProg);
        } catch {
          // GL teardown is best-effort; the context may be mid-loss.
        }
      }
    }

    activeCleanup = cleanupHorizonCanvas;

    customWallpaper = detectCustomWallpaper();
    if (isHorizonTheme()) {
      document.documentElement.dataset.horizonGl = "active";
      measureWorkspaceCenter();
      currentCenterX = targetCenterX;
      rebuildTargets();
      renderFrame(4.2);
      if (canAnimate()) {
        lastDrawMs = performance.now();
        rafId = requestAnimationFrame(tick);
      }
    } else if (customWallpaper) {
      document.documentElement.dataset.horizonGl = "wallpaper";
    }
  }

  // Defer WebGL startup until after first paint/idle so the fallback CSS
  // horizon is interactive immediately and shader compilation never blocks
  // initial page load.
  whenIdle(() => {
    void initHorizonCanvas();
  });
})();
