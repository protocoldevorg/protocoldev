const vsSource = `
  attribute vec2 a_pos;
  void main() {
    gl_Position = vec4(a_pos, 0.0, 1.0);
  }
`;

const fsSource = `
  precision highp float;
  uniform vec2 u_res;
  uniform float u_time;
  uniform vec2 u_mouse;

  vec3 permute(vec3 x) {
    return mod(((x * 34.0) + 1.0) * x, 289.0);
  }

  float snoise(vec2 v) {
    const vec4 C = vec4(
      0.211324865405187,
      0.366025403784439,
      -0.577350269189626,
      0.024390243902439
    );
    vec2 i = floor(v + dot(v, C.yy));
    vec2 x0 = v - i + dot(i, C.xx);
    vec2 i1 = (x0.x > x0.y) ? vec2(1.0, 0.0) : vec2(0.0, 1.0);
    vec4 x12 = x0.xyxy + C.xxzz;
    x12.xy -= i1;
    i = mod(i, 289.0);
    vec3 p = permute(
      permute(i.y + vec3(0.0, i1.y, 1.0)) + i.x + vec3(0.0, i1.x, 1.0)
    );
    vec3 m = max(
      0.5 - vec3(dot(x0, x0), dot(x12.xy, x12.xy), dot(x12.zw, x12.zw)),
      0.0
    );
    m = m * m;
    m = m * m;
    vec3 x = 2.0 * fract(p * C.www) - 1.0;
    vec3 h = abs(x) - 0.5;
    vec3 ox = floor(x + 0.5);
    vec3 a0 = x - ox;
    m *= 1.79284291400159 - 0.85373472095314 * (a0 * a0 + h * h);
    vec3 g;
    g.x = a0.x * x0.x + h.x * x0.y;
    g.yz = a0.yz * x12.xz + h.yz * x12.yw;
    return 130.0 * dot(m, g);
  }

  // Compute directional silk fiber modulation along a ribbon coordinate (across d, along y)
  float silkWeave(float d, float y, float t, float seed) {
    float nBroad = snoise(vec2(d * 3.8 + seed, y * 1.1 - t * 0.45));
    float nFine  = snoise(vec2(d * 18.0 + nBroad * 0.7 + seed, y * 1.6 - t * 0.6));
    float strand = sin(d * 90.0 + nBroad * 3.5 + nFine * 1.8) * 0.5 + 0.5;
    return mix(0.94, 1.04, 0.55 * nFine + 0.45 * strand);
  }

  void main() {
    vec2 uv = gl_FragCoord.xy / u_res.xy;
    float aspect = u_res.x / max(u_res.y, 1.0);
    vec2 p = vec2(uv.x * aspect, uv.y);
    vec2 m = vec2(u_mouse.x * aspect, u_mouse.y);

    // Slow, natural breeze
    float t = u_time * 0.065;

    // Gentle magnetic cursor drift
    vec2 toMouse = m - p;
    float distSq = dot(toMouse, toMouse);
    float pull = exp(-distSq * 2.8) * 0.22;
    vec2 q = p + toMouse * pull;
    float qy = clamp(q.y, -0.2, 1.2);
    float qx = q.x / max(aspect, 0.5);

    // Subtle organic wind undulation shared by the braided currents
    float wind = 0.025 * sin(qy * 3.4 + t * 1.1) + 0.015 * snoise(vec2(qy * 1.8, t * 0.5));

    // Base warm paper canvas (#f2f4f0)
    vec3 col = vec3(0.949, 0.957, 0.941);

    // ============================================================
    // LAYER 1: Lower orchid-magenta & coral veil (Identity stream)
    // Sweeps from upper-center-left down to lower-right
    // ============================================================
    float c1 = 0.86 - 0.54 * qy + 0.07 * sin(qy * 2.8 + t * 0.9) + wind;
    float w1 = mix(0.20, 0.34, pow(clamp(qy, 0.0, 1.0), 0.75));
    float d1 = (qx - c1) / w1;
    if (abs(d1) < 1.25) {
      float alpha1 = (1.0 - smoothstep(0.35, 1.05, abs(d1))) * 0.76;
      // Feather bottom/left softly so hero headline stays crisp
      alpha1 *= smoothstep(0.08, 0.38, qx + qy * 0.45);
      vec3 skyBlue  = vec3(0.67, 0.82, 1.00);
      vec3 orchid   = vec3(0.96, 0.45, 0.84);
      vec3 coral    = vec3(0.97, 0.43, 0.46);
      vec3 layer1 = mix(skyBlue, orchid, smoothstep(-0.85, -0.05, d1));
      layer1 = mix(layer1, coral, smoothstep(0.10, 0.85, d1));
      layer1 *= silkWeave(d1, qy, t, 1.7);
      col = mix(col, min(layer1, 1.0), alpha1);
    }

    // ============================================================
    // LAYER 2: Broad luminous sky-periwinkle -> saffron -> coral veil
    // (Commerce & energy current sweeping diagonally over Layer 1)
    // ============================================================
    float c2 = 0.76 - 0.50 * qy + 0.09 * sin(qy * 3.3 + 0.7 + t) + wind * 1.2;
    float w2 = mix(0.18, 0.38, pow(clamp(qy, 0.0, 1.0), 0.85));
    float d2 = (qx - c2) / w2;
    if (abs(d2) < 1.25) {
      float leftFeather = smoothstep(-1.05, -0.35, d2);
      float rightEdge   = smoothstep(1.02, 0.76, d2);
      float alpha2 = leftFeather * rightEdge * 0.88;
      alpha2 *= smoothstep(0.05, 0.36, qx + qy * 0.42);

      vec3 periwinkle = vec3(0.69, 0.82, 0.99);
      vec3 lavender   = vec3(0.76, 0.67, 0.99);
      vec3 saffron    = vec3(0.99, 0.66, 0.14);
      vec3 warmOrange = vec3(0.98, 0.46, 0.17);
      vec3 terracotta = vec3(0.89, 0.31, 0.28);

      vec3 layer2 = mix(periwinkle, lavender, smoothstep(-0.92, -0.45, d2));
      layer2 = mix(layer2, saffron, smoothstep(-0.48, 0.15, d2));
      layer2 = mix(layer2, warmOrange, smoothstep(0.15, 0.62, d2));
      layer2 = mix(layer2, terracotta, smoothstep(0.60, 0.95, d2));

      // Soft sunlit fold highlight near the right crest (non-metallic warm tint)
      float crest2 = exp(-pow((d2 - 0.74) * 5.2, 2.0));
      layer2 = mix(layer2, vec3(1.0, 0.83, 0.68), crest2 * 0.34);
      layer2 *= silkWeave(d2, qy, t, 4.3);
      col = mix(col, min(layer2, 1.0), alpha2);
    }

    // ============================================================
    // LAYER 3: Sculptural foreground braid fold (Agent connectivity)
    // Twists up from bottom-right across the main stream
    // ============================================================
    float c3 = 0.88 - 0.24 * qy + 0.08 * cos(qy * 4.1 - t * 0.85) + wind * 0.8;
    float w3 = mix(0.16, 0.12, clamp(qy, 0.0, 1.0));
    float d3 = (qx - c3) / w3;
    if (abs(d3) < 1.25) {
      float leftCrisp = smoothstep(-1.02, -0.78, d3);
      float rightSoft = (1.0 - smoothstep(0.25, 1.10, d3));
      float alpha3 = leftCrisp * rightSoft * 0.90;

      vec3 peachRim  = vec3(0.99, 0.66, 0.58);
      vec3 irisViolet= vec3(0.54, 0.42, 0.96);
      vec3 amberGlow = vec3(0.99, 0.68, 0.28);
      vec3 roseTail  = vec3(0.97, 0.50, 0.66);

      vec3 layer3 = mix(peachRim, irisViolet, smoothstep(-0.78, -0.15, d3));
      layer3 = mix(layer3, amberGlow, smoothstep(-0.15, 0.52, d3));
      layer3 = mix(layer3, roseTail, smoothstep(0.52, 0.98, d3));

      // Luminous translucent silk rim along the folded edge
      float rim3 = exp(-pow((d3 + 0.76) * 5.5, 2.0));
      layer3 = mix(layer3, vec3(1.0, 0.88, 0.82), rim3 * 0.42);
      layer3 *= silkWeave(d3, qy, t, 9.1);
      col = mix(col, min(layer3, 1.0), alpha3);
    }

    // Extra gentle left-column readability veil on portrait/mobile
    if (aspect < 1.0) {
      float mobileSoften = mix(0.45, 0.82, smoothstep(0.0, 0.85, 1.0 - uv.y));
      col = mix(vec3(0.949, 0.957, 0.941), col, mobileSoften);
    }

    gl_FragColor = vec4(col, 1.0);
  }
`;

function shader(gl, type, source) {
  const handle = gl.createShader(type);
  if (!handle) return null;
  gl.shaderSource(handle, source);
  gl.compileShader(handle);
  if (gl.getShaderParameter(handle, gl.COMPILE_STATUS)) return handle;
  gl.deleteShader(handle);
  return null;
}

function prepare(gl) {
  const vertex = shader(gl, gl.VERTEX_SHADER, vsSource);
  const fragment = shader(gl, gl.FRAGMENT_SHADER, fsSource);
  const program = vertex && fragment ? gl.createProgram() : null;
  if (program) {
    gl.attachShader(program, vertex);
    gl.attachShader(program, fragment);
    gl.linkProgram(program);
  }
  if (vertex) gl.deleteShader(vertex);
  if (fragment) gl.deleteShader(fragment);
  if (!program || !gl.getProgramParameter(program, gl.LINK_STATUS)) {
    if (program) gl.deleteProgram(program);
    return null;
  }

  const corners = gl.createBuffer();
  const position = gl.getAttribLocation(program, "a_pos");
  if (!corners || position < 0) {
    if (corners) gl.deleteBuffer(corners);
    gl.deleteProgram(program);
    return null;
  }
  gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, corners);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(position);
  gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
  return {
    size: gl.getUniformLocation(program, "u_res"),
    time: gl.getUniformLocation(program, "u_time"),
    pointer: gl.getUniformLocation(program, "u_mouse"),
  };
}

function startSilk(canvas) {
  const gl = canvas.getContext("webgl", { alpha: true, antialias: true, powerPreference: "low-power" });
  if (!gl) return;
  let uniforms = prepare(gl);
  if (!uniforms) return;

  const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const hero = canvas.dataset.pdSilk === "hero";
  const target = [0.76, 0.48];
  const cursor = [...target];
  let frameId = 0;
  let visible = true;
  let lastDraw = -Infinity;

  function resize() {
    const { width, height } = canvas.getBoundingClientRect();
    const dpr = Math.min(devicePixelRatio || 1, hero ? 2 : 1.5);
    const scale = hero ? dpr : Math.min(dpr, Math.sqrt(750_000 / Math.max(width * height, 1)));
    canvas.width = Math.max(1, Math.round(width * scale));
    canvas.height = Math.max(1, Math.round(height * scale));
    gl.viewport(0, 0, canvas.width, canvas.height);
  }

  function draw(time) {
    if (!uniforms) return;
    gl.uniform2f(uniforms.size, canvas.width, canvas.height);
    gl.uniform1f(uniforms.time, time);
    gl.uniform2f(uniforms.pointer, ...cursor);
    gl.drawArrays(gl.TRIANGLES, 0, 6);
    canvas.classList.add("pd-silk-ready");
  }

  function shouldAnimate() {
    return uniforms && visible && !document.hidden && !reducedMotion.matches;
  }

  function tick(now) {
    frameId = 0;
    if (!shouldAnimate()) return;
    if (hero || now - lastDraw >= 32) {
      cursor[0] += (target[0] - cursor[0]) * .04;
      cursor[1] += (target[1] - cursor[1]) * .04;
      draw(now / 1000);
      lastDraw = now;
    }
    frameId = requestAnimationFrame(tick);
  }

  function updateMotion() {
    if (frameId) cancelAnimationFrame(frameId);
    frameId = 0;
    if (!uniforms) {
      canvas.dataset.silkState = "fallback";
    } else if (shouldAnimate()) {
      canvas.dataset.silkState = "animated";
      frameId = requestAnimationFrame(tick);
    } else {
      canvas.dataset.silkState = reducedMotion.matches ? "static" : "paused";
      if (reducedMotion.matches) {
        cursor[0] = .76;
        cursor[1] = .48;
        draw(1.4);
      }
    }
  }

  if (hero) {
    window.addEventListener("pointermove", (event) => {
      if (reducedMotion.matches) return;
      target[0] = Math.min(Math.max(event.clientX / innerWidth, 0), 1);
      target[1] = Math.min(Math.max(1 - event.clientY / innerHeight, 0), 1);
    }, { passive: true });
  } else if ("IntersectionObserver" in window) {
    const visibility = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      updateMotion();
    });
    visibility.observe(canvas);
  }

  const onResize = () => {
    if (uniforms) {
      resize();
      draw(1.4);
    }
  };
  if ("ResizeObserver" in window) new ResizeObserver(onResize).observe(canvas);
  else window.addEventListener("resize", onResize, { passive: true });
  reducedMotion.addEventListener("change", updateMotion);
  document.addEventListener("visibilitychange", updateMotion);
  canvas.addEventListener("webglcontextlost", (event) => {
    event.preventDefault();
    uniforms = null;
    canvas.classList.remove("pd-silk-ready");
    updateMotion();
  });
  canvas.addEventListener("webglcontextrestored", () => {
    uniforms = prepare(gl);
    resize();
    updateMotion();
  });
  resize();
  draw(1.4);
  updateMotion();
}

for (const canvas of document.querySelectorAll("canvas[data-pd-silk]")) {
  canvas.dataset.silkState = "fallback";
  try { startSilk(canvas); }
  catch { /* The canvas keeps its static CSS palette if WebGL is unavailable. */ }
}
