async function main() {
  const drill = await fetch("/api/drill.json").then((r) => r.json());
  const shared = await fetch("/shared_content.json").then((r) => r.json());

  document.getElementById("heading").textContent = drill.card_data.heading;
  document.getElementById("meaning").textContent = drill.card_data.meaning;

  const table = document.getElementById("state-table");
  const headRow = document.createElement("tr");
  for (const col of drill.card_data.card.columns) {
    const th = document.createElement("th");
    th.textContent = col;
    headRow.appendChild(th);
  }
  table.appendChild(headRow);
  for (const row of drill.card_data.card.rows) {
    const tr = document.createElement("tr");
    for (const cell of row) {
      const td = document.createElement("td");
      td.textContent = cell;
      td.id = "cell-" + String(cell).replace(/[^a-zA-Z0-9]/g, "");
      tr.appendChild(td);
    }
    table.appendChild(tr);
  }

  document.getElementById("hostname-token").textContent = shared.hostname_token;
  document.getElementById("sql").textContent = drill.card_data.card.sql;
  document.getElementById("sql").id = "sql";
  document.getElementById("body-inspect").textContent = shared.body_text;
  document.getElementById("headers-inspect").textContent = shared.headers_text;

  document.getElementById("btn-reload").addEventListener("click", () => location.reload());
}
main();
