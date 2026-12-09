/* New letter packet: put ticked TransUnion accounts into the letters box.
   Inserts at the cursor if the box has been clicked into, otherwise at the
   end. Plain text in the packet's own markup (bullets, **bold**). */
(function () {
  var insert = document.querySelector("[data-fill-insert]");
  var box = document.getElementById("letters");
  if (!insert || !box) return;
  var touched = false;
  box.addEventListener("focus", function () { touched = true; });

  function line(cb) {
    var d = cb.dataset;
    if (d.kind === "inquiry") {
      return "- **" + d.creditor + "**, hard inquiry" + (d.date ? " dated " + d.date : "");
    }
    var parts = ["**" + d.creditor + "**"];
    if (d.account) parts.push("Account #: " + d.account);
    if (d.status) parts.push("Reported as: " + d.status);
    if (d.balance) parts.push("Balance: $" + d.balance);
    return "- " + parts.join(", ");
  }

  insert.addEventListener("click", function () {
    var picked = document.querySelectorAll('input[name="acct"]:checked');
    if (!picked.length) {
      var was = insert.textContent;
      insert.textContent = "Tick at least one account";
      setTimeout(function () { insert.textContent = was; }, 1800);
      return;
    }
    var text = Array.prototype.map.call(picked, line).join("\n");
    var v = box.value, start, end;
    if (touched) { start = box.selectionStart; end = box.selectionEnd; }
    else { start = end = v.length; if (v && !/\n$/.test(v)) text = "\n" + text; }
    box.value = v.slice(0, start) + text + v.slice(end);
    box.focus();
    box.selectionStart = box.selectionEnd = start + text.length;
    box.dispatchEvent(new Event("input", { bubbles: true }));
  });

  var all = document.querySelector("[data-fill-all]");
  if (all) all.addEventListener("click", function () {
    document.querySelectorAll('input[name="acct"][data-negative="1"]').forEach(function (cb) { cb.checked = true; });
  });
})();
