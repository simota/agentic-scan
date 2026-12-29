function post(url, body) {
  return fetch(url, { method: "POST", body });
}

function openOrder(id) { location.href = "/orders/" + id; }

function saveNote(id) {
  const form = new FormData();
  form.append("note", document.getElementById("note").value);
  post("/orders/" + id + "/note", form);
}

function markDone(id) { post("/orders/" + id + "/done"); }

function voidInvoice(id) { post("/invoices/" + id + "/void").then(() => location.reload()); }
