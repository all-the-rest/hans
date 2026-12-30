(() => {
  // This executes in a server-selected isolated CDP world. No input values,
  // page text, or URLs are read. Only a boolean result crosses the wire.
  const key = "__hansPreviewGuard";
  const selector = "input,textarea,select,[type=password],[contenteditable]:not([contenteditable=false]),iframe,frame,object,embed";
  const rule = selector + "{transition:none!important;visibility:hidden!important;opacity:0!important;-webkit-text-fill-color:transparent!important}";
  const previous = globalThis[key];
  let cleanup;
  try {
    if (previous && typeof previous.stop === "function") previous.stop();
    if (!document.documentElement || !("adoptedStyleSheets" in document)) return false;
    const sheet = previous && previous.sheet instanceof CSSStyleSheet ? previous.sheet : new CSSStyleSheet();
    sheet.replaceSync(rule);
    const expectedRule = sheet.cssRules[0].cssText;

    // Include open shadow trees. Embedded browsing contexts are themselves
    // hidden; cross-origin frame contents are never inspected. Bound the
    // traversal, not only the number of returned controls.
    const scan = () => {
      const roots = [document];
      const controls = [];
      let count = 0;
      for (let i = 0; i < roots.length; i++) {
        const walker = document.createTreeWalker(roots[i], NodeFilter.SHOW_ELEMENT);
        for (let element = walker.nextNode(); element; element = walker.nextNode()) {
          if (++count > 20000) throw new Error("frame redaction unavailable");
          if (element.matches(selector)) controls.push(element);
          if (element.shadowRoot) {
            if (roots.length >= 128) throw new Error("frame redaction unavailable");
            roots.push(element.shadowRoot);
          }
        }
      }
      return { roots, controls };
    };
    const hidden = element => {
      const style = getComputedStyle(element);
      return style.display === "none" || (style.visibility === "hidden" && style.opacity === "0");
    };
    const initial = scan();
    for (const root of initial.roots) {
      if (!("adoptedStyleSheets" in root)) return false;
      if (!root.adoptedStyleSheets.includes(sheet)) {
        root.adoptedStyleSheets = [...root.adoptedStyleSheets, sheet];
      }
    }
    // A constructed sheet covers new ordinary controls immediately; the
    // inline declarations also outrank conflicting author's inline styles.
    // Reapply on every capture, never trust a marker from a previous still.
    for (const element of initial.controls) {
      if (!element.style) return false;
      element.setAttribute("data-hans-scrub", "1");
      element.style.setProperty("transition", "none", "important");
      element.style.setProperty("visibility", "hidden", "important");
      element.style.setProperty("opacity", "0", "important");
      element.style.setProperty("-webkit-text-fill-color", "transparent", "important");
      if (!hidden(element)) return false;
    }
    let dirty = false;
    let timer;
    const observer = new MutationObserver(() => {
      dirty = true;
      observer.disconnect();
    });
    const stop = () => {
      observer.disconnect();
      clearTimeout(timer);
      globalThis[key] = { sheet };
    };
    cleanup = stop;
    const check = () => {
      try {
        if (dirty || observer.takeRecords().length !== 0 ||
            sheet.cssRules.length !== 1 || sheet.cssRules[0].cssText !== expectedRule) return false;
        const current = scan();
        return current.roots.length === initial.roots.length &&
          current.roots.every((root, index) => root === initial.roots[index] && root.adoptedStyleSheets.includes(sheet)) &&
          current.controls.every(hidden);
      } catch {
        return false;
      } finally {
        stop();
      }
    };
    for (const root of initial.roots) {
      observer.observe(root, { subtree: true, childList: true, attributes: true, characterData: true });
    }
    globalThis[key] = { sheet, stop, check };
    // A timeout or canceled screenshot cannot leave an observer retaining a
    // page indefinitely. A later still creates its own capture window.
    timer = setTimeout(() => { dirty = true; stop(); }, 10000);
    return true;
  } catch {
    if (cleanup) cleanup();
    return false;
  }
})()
