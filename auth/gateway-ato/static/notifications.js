(function () {
  var list = document.getElementById("notif-list");
  var markAll = document.getElementById("mark-all-read");

  if (list) {
    list.addEventListener("click", function (ev) {
      if (ev.target.classList.contains("btn-read")) {
        var li = ev.target.closest("li");
        var id = li.dataset.id;

        var body = { params: { updates: [{ param: "notification", value: { id: id }, op: "a" }] } };
        fetch("/app/notifications/read", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        }).then(r => r.json()).then(data => {
          if (data.error === false) {
            li.classList.remove("notif-unread");
            var dot = li.querySelector(".dot-unread");
            if (dot) dot.remove();
            ev.target.remove();
          }
        });
      }
    });
  }

  if (markAll) {
    markAll.addEventListener("click", function () {
      var body = { params: { updates: [{ param: "notification", value: { all: true }, op: "a" }] } };
      fetch("/app/notifications/read", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      }).then(r => r.json()).then(data => {
        if (data.error === false) {
          location.reload();
        }
      });
    });
  }
})();
