(() => {
  const state = globalThis.__hansPreviewGuard;
  return !!state && typeof state.check === "function" && state.check() === true;
})()
