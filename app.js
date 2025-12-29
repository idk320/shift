export function qs(sel){ return document.querySelector(sel); }

export async function api(path, { method="GET", body } = {}) {
  const res = await fetch(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(()=> ({}));
  if (!res.ok) throw new Error(data.error || "Request failed");
  return data;
}

export function fmtLocal(dtIso){
  if (!dtIso) return "";
  const d = new Date(dtIso);
  return d.toLocaleString(undefined, { hour:"2-digit", minute:"2-digit" , weekday:"short", month:"short", day:"2-digit" });
}

export function mondayOf(date = new Date()){
  const d = new Date(date);
  const day = (d.getDay() + 6) % 7; // Mon=0
  d.setDate(d.getDate() - day);
  d.setHours(0,0,0,0);
  return d;
}

export function toYmd(date){
  const d = new Date(date);
  const y = d.getFullYear();
  const m = String(d.getMonth()+1).padStart(2,"0");
  const day = String(d.getDate()).padStart(2,"0");
  return `${y}-${m}-${day}`;
}

export function pillStatus(status){
  if (status === "approved") return `<span class="pill ok">Approved</span>`;
  if (status === "denied") return `<span class="pill danger">Denied</span>`;
  return `<span class="pill warn">Pending</span>`;
}
