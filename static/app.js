// Cópia de comandos para a área de transferência (offline, sem libs).
document.addEventListener('click', function (e) {
  const btn = e.target.closest('.copy');
  if (!btn) return;
  const txt = btn.getAttribute('data-cmd') || '';
  const done = () => { const o = btn.textContent; btn.textContent = 'copiado!'; setTimeout(() => btn.textContent = o, 1200); };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(txt).then(done).catch(() => fallback(txt, done));
  } else { fallback(txt, done); }
});
function fallback(txt, done) {
  const ta = document.createElement('textarea');
  ta.value = txt; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); done(); } catch (_) {}
  document.body.removeChild(ta);
}
