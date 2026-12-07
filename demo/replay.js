// Click-through replay. Reads window.DEMO (steps.js). Text goes in with textContent only.
(function () {
  "use strict";
  var steps = (window.DEMO && window.DEMO.steps) || [];
  var root = document.getElementById("replay");
  if (!steps.length || !root) return;
  var i = 0;
  var el = {
    count: document.getElementById("count"), title: document.getElementById("step-title"),
    stage: document.getElementById("stage"), text: document.getElementById("step-text"),
    prev: document.getElementById("prev"), next: document.getElementById("next"), list: document.getElementById("steps")
  };

  function make(tag, text) { var n = document.createElement(tag); if (text) n.textContent = text; return n; }

  function render() {
    var s = steps[i];
    el.count.textContent = "Step " + (i + 1) + " of " + steps.length;
    el.title.textContent = s.title;
    while (el.stage.firstChild) el.stage.removeChild(el.stage.firstChild);
    if (s.kind === "card") {
      var card = make("div"); card.className = "card";
      var ul = make("ul");
      s.bullets.forEach(function (b) { ul.appendChild(make("li", b)); });
      card.appendChild(ul); el.stage.appendChild(card);
      el.text.textContent = "";
    } else {
      var img = document.createElement("img");
      img.setAttribute("src", "shots/" + s.id + ".png");
      img.setAttribute("alt", "Screenshot: " + s.title);
      el.stage.appendChild(img);
      el.text.textContent = s.caption + " " + s.detail;
    }
    el.prev.disabled = i === 0; el.next.disabled = i === steps.length - 1;
    Array.prototype.forEach.call(el.list.children, function (li, k) {
      var b = li.firstChild;
      if (k === i) b.setAttribute("aria-current", "step"); else b.removeAttribute("aria-current");
    });
  }

  function go(k) { if (k >= 0 && k < steps.length) { i = k; render(); } }

  steps.forEach(function (s, k) {
    var li = make("li"); var b = make("button", String(k + 1));
    b.setAttribute("type", "button"); b.setAttribute("aria-label", "Go to step " + (k + 1) + ": " + s.title);
    b.addEventListener("click", function () { go(k); });
    li.appendChild(b); el.list.appendChild(li);
  });
  el.prev.addEventListener("click", function () { go(i - 1); });
  el.next.addEventListener("click", function () { go(i + 1); });
  document.addEventListener("keydown", function (e) {
    if (e.target && /^(INPUT|TEXTAREA|SELECT|VIDEO)$/.test(e.target.tagName)) return;
    if (e.key === "ArrowRight") go(i + 1); else if (e.key === "ArrowLeft") go(i - 1);
  });
  root.hidden = false; render();
})();
