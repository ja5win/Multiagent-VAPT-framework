/* Minimal lab stand-in for the NeoLend React frontend. */
let TOKEN = sessionStorage.getItem('nl_token') || '';

async function doLogin(ev) {
  ev.preventDefault();
  const out = document.getElementById('out');
  try {
    const r = await fetch('/api/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username: document.getElementById('u').value,
        password: document.getElementById('p').value,
      }),
    });
    const j = await r.json();
    if (r.ok) {
      TOKEN = j.token;
      sessionStorage.setItem('nl_token', TOKEN);
      out.textContent = 'Signed in as ' + j.full_name + ' (role ' + j.role + ')';
    } else {
      out.textContent = JSON.stringify(j, null, 2);
    }
  } catch (e) {
    out.textContent = String(e);
  }
  return false;
}
