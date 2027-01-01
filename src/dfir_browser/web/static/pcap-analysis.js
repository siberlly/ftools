(function () {
  "use strict";

  function renderRows(root, key, rows) {
    var body = root.querySelector('[data-analysis-table="' + key + '"]');
    if (!body) return;
    body.textContent = "";
    rows.forEach(function (row) {
      var tr = document.createElement("tr");
      var name = document.createElement("td");
      name.textContent = row.name;
      var count = document.createElement("td");
      count.className = "num";
      count.textContent = Number(row.packets).toLocaleString();
      tr.append(name, count);
      body.appendChild(tr);
    });
    if (!rows.length) {
      var tr = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 2;
      cell.textContent = "Không có dữ liệu";
      tr.appendChild(cell);
      body.appendChild(tr);
    }
  }

  function showSummaryError(root, message) {
    root.querySelectorAll("[data-analysis-table]").forEach(function (body) {
      body.textContent = "";
      var row = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 2;
      cell.textContent = message;
      row.appendChild(cell);
      body.appendChild(row);
    });
  }

  function fetchJson(url) {
    return fetch(url, { credentials: "same-origin" }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok) throw new Error(typeof data.error === "string" ? data.error : "Yêu cầu thất bại");
        return data;
      });
    });
  }

  function renderHttpFiles(panel) {
    var body = panel.querySelector("[data-http-files-rows]");
    var query = panel.querySelector("[data-http-file-search]").value.trim().toLowerCase();
    var files = (panel.__httpFiles || []).filter(function (file) {
      return !query || [file.name, file.media_type, file.url, file.host]
        .some(function (value) { return String(value || "").toLowerCase().includes(query); });
    });
    body.textContent = "";
    files.forEach(function (file) {
      var row = document.createElement("tr");
      row.setAttribute("data-http-file-id", String(file.id));
      row.setAttribute("aria-selected", "false");
      row.tabIndex = 0;
      [file.id, file.name, file.media_type, Number(file.size).toLocaleString() + " B",
        String(file.sha256 || "—").slice(0, 16) + (file.sha256 ? "…" : ""),
        file.status, file.complete ? "complete" : "incomplete",
        file.url || "—"].forEach(function (value) {
        var cell = document.createElement("td");
        cell.textContent = String(value);
        cell.title = String(value);
        row.appendChild(cell);
      });
      body.appendChild(row);
    });
    if (!files.length) {
      var row = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 8;
      cell.textContent = query ? "Không có tệp khớp tìm kiếm." : "Không tìm thấy tệp phản hồi HTTP.";
      row.appendChild(cell);
      body.appendChild(row);
    }
  }

  function showHttpFile(panel, id) {
    var base = panel.getAttribute("data-http-files-url");
    var detail = panel.querySelector("[data-http-file-detail]");
    var content = panel.querySelector("[data-http-file-content]");
    var meta = panel.querySelector("[data-http-file-meta]");
    detail.hidden = false;
    content.textContent = "Đang tải xem trước…";
    meta.textContent = "";
    panel.setAttribute("data-current-http-file", String(id));
    panel.querySelectorAll("[data-http-file-id]").forEach(function (row) {
      row.setAttribute("aria-selected", row.getAttribute("data-http-file-id") === String(id) ? "true" : "false");
    });
    fetchJson(base + "/" + id).then(function (file) {
      if (panel.getAttribute("data-current-http-file") !== String(id)) return;
      panel.querySelector("[data-http-file-title]").textContent = file.name;
      panel.querySelector("[data-http-file-download]").href = base + "/" + id + "?mode=download";
      meta.textContent = file.media_type + " · " + Number(file.size).toLocaleString() +
        " byte · HTTP " + file.status + " · " + (file.complete ? "complete" : "incomplete") +
        (file.content_encoding ? " · " + file.content_encoding + (file.decoded ? " decoded" : " encoded") : "") +
        (file.session_id != null ? " · session " + file.session_id : "") +
        (file.session_first_packet != null ? " (from packet " + file.session_first_packet + ")" : "") +
        (file.url ? " · " + file.url : "");
      content.textContent = "";
      if (file.preview_kind === "image") {
        var image = document.createElement("img");
        image.src = base + "/" + id + "?mode=image";
        image.alt = "Captured image: " + file.name;
        image.className = "http-file-image";
        content.appendChild(image);
      } else if (file.preview_kind === "text") {
        var pre = document.createElement("pre");
        pre.className = "packet-data http-file-text";
        pre.textContent = file.preview_text || "(Tệp văn bản rỗng)";
        content.appendChild(pre);
        if (file.preview_truncated) {
          var note = document.createElement("p");
          note.className = "muted small-note";
          note.textContent = "Xem trước hiển thị 128 KiB đầu. Tải xuống để lấy byte gốc của capture.";
          content.appendChild(note);
        }
      } else {
        content.textContent = "Tệp nhị phân. Dùng nút Tải xuống để xem byte gốc của capture.";
      }
    }).catch(function (error) {
      if (panel.getAttribute("data-current-http-file") === String(id)) content.textContent = error.message;
    });
  }

  function exportHttpFiles(panel) {
    var button = panel.querySelector("[data-http-export]");
    var status = panel.querySelector("[data-http-export-status]");
    if (!button || button.disabled || button.__busy) return;
    button.__busy = true;
    button.disabled = true;
    status.classList.remove("error");
    status.textContent = "Đang xuất các tệp đã dựng lại…";
    var form = new URLSearchParams();
    form.set("csrf_token", panel.getAttribute("data-csrf-token") || "");
    fetch(panel.getAttribute("data-http-export-url"), {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString()
    }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok || !data.ok) {
          throw new Error(typeof data.error === "string" ? data.error : "Xuất thất bại");
        }
        status.textContent = "Exported " + data.exported + " file(s) to " + data.directory +
          (data.limited ? " (đã chạm giới hạn an toàn; một số tệp có thể bị bỏ qua)." : ".");
      });
    }).catch(function (error) {
      status.classList.add("error");
      status.textContent = "Xuất thất bại: " + error.message;
    }).then(function () {
      button.__busy = false;
      button.disabled = false;
    });
  }

  function loadHttpFiles(panel) {
    if (panel.__httpFilesLoaded || panel.__httpFilesLoading) return;
    panel.__httpFilesLoading = true;
    var status = panel.querySelector("[data-http-files-status]");
    status.textContent = "Scanning HTTP response bodies…";
    fetchJson(panel.getAttribute("data-http-files-url")).then(function (data) {
      panel.__httpFilesLoading = false;
      panel.__httpFilesLoaded = true;
      panel.__httpFiles = data.files;
      renderHttpFiles(panel);
      var exportButton = panel.querySelector("[data-http-export]");
      if (exportButton) exportButton.disabled = !data.files.length;
      status.textContent = data.files.length + " tệp được tìm thấy trong " + data.scanned_flows +
        " TCP flow(s)." + (data.limited ? " Đã chạm giới hạn an toàn; một số tệp có thể bị bỏ qua." : "");
    }).catch(function (error) {
      panel.__httpFilesLoading = false;
      status.textContent = "Quét tệp thất bại: " + error.message + ". Chọn Tệp để thử lại.";
    });
  }

  function renderInventory(panel, kind, data) {
    var body = panel.querySelector('[data-inventory-rows="' + kind + '"]');
    if (!body) return;
    body.textContent = "";
    var items = (data && data.items) || [];
    items.forEach(function (row) {
      var tr = document.createElement("tr");
      inventoryCells(kind, row).forEach(function (value) {
        var cell = document.createElement("td");
        cell.textContent = value == null ? "—" : String(value);
        cell.title = cell.textContent;
        tr.appendChild(cell);
      });
      body.appendChild(tr);
    });
    if (!items.length) {
      var empty = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 8;
      cell.textContent = "Không có bản ghi.";
      empty.appendChild(cell);
      body.appendChild(empty);
    }
  }

  function inventoryCells(kind, row) {
    if (kind === "hosts") {
      return [row.address, Number(row.packets).toLocaleString(),
        Number(row.bytes).toLocaleString(), Number(row.sent_packets).toLocaleString(),
        Number(row.recv_packets).toLocaleString(), Number(row.session_count).toLocaleString(),
        row.first_time || "—", row.last_time || "—"];
    }
    if (kind === "flows") {
      var state = [row.saw_syn ? "SYN" : "no SYN", row.closed ? "closed" : "open"];
      if (row.saw_rst) state.push("RST");
      return [row.session_id, row.protocol,
        row.a_ip + ":" + row.a_port + " → " + row.b_ip + ":" + row.b_port,
        Number(row.packets).toLocaleString(), Number(row.bytes).toLocaleString(),
        state.join(" · "), row.tls_sni ? row.tls_sni + (row.tls_version ? " / " + row.tls_version : "") : "—",
        row.first_time || "—"];
    }
    if (kind === "dns") {
      return [row.ordinal, row.time || "—", row.direction, row.qname,
        row.qtype_name || row.qtype, row.rcode_name,
        Number(row.answer_count).toLocaleString(),
        row.complete ? "complete" : "incomplete" + (row.malformed ? " (malformed)" : "") +
          (row.truncated ? " (truncated)" : "")];
    }
    var subject = "";
    if (row.certificates && row.certificates.length) {
      subject = row.certificates[0].subject || row.certificates[0].parse_error || "";
    }
    return [row.session_id, row.client_ip + ":" + row.client_port + " → " +
      row.server_ip + ":" + row.server_port, row.sni || "—", row.tls_version || "—",
      row.cipher_suite || "—", Number(row.certificate_count).toLocaleString(),
      subject || "—", row.complete ? "complete" : "incomplete" +
        (row.encrypted ? " (encrypted)" : "")];
  }

  function loadInventory(panel, kind) {
    var root = panel;
    var status = root.querySelector('[data-inventory-status="' + kind + '"]');
    var search = root.querySelector('[data-inventory-search="' + kind + '"]');
    if (!status || !search) return;
    if (root.__inventoryLoading) return;
    root.__inventoryLoading = true;
    var base = {
      hosts: root.getAttribute("data-pcap-hosts-url"),
      flows: root.getAttribute("data-pcap-flows-url"),
      dns: root.getAttribute("data-pcap-dns-url"),
      tls: root.getAttribute("data-pcap-tls-url")
    }[kind];
    if (!base) { root.__inventoryLoading = false; return; }
    var url = new URL(base, window.location.origin);
    var text = search.value.trim();
    if (text) {
      if (kind === "hosts") url.searchParams.set("query", text);
      else if (kind === "flows") url.searchParams.set("query", text);
      else if (kind === "dns") url.searchParams.set("qname", text);
      else if (kind === "tls") url.searchParams.set("sni", text);
    }
    status.textContent = "Building the capture inventory…";
    fetchJson(url.toString()).then(function (data) {
      root.__inventoryLoading = false;
      renderInventory(root, kind, data);
      status.textContent = Number(data.total).toLocaleString() + " bản ghi" +
        (data.truncated ? " · inventory was limited and may be incomplete." : "");
    }).catch(function (error) {
      root.__inventoryLoading = false;
      status.textContent = "Tải kiểm kê thất bại: " + error.message;
    });
  }

  // --------------------------------------------------------------- artifacts
  function artifactBase(panel) {
    var root = panel.closest("[data-pcap-artifacts-base]") || panel;
    return root.getAttribute("data-pcap-artifacts-base") || "";
  }

  function artifactItems(panel, kind, searchText, source) {
    var base = artifactBase(panel);
    var url = new URL(base + "/" + kind, window.location.origin);
    url.searchParams.set("page_size", "200");
    var text = (searchText || "").trim();
    if (text) {
      if (kind === "parameters") url.searchParams.set("query", text);
      else if (kind === "credentials") url.searchParams.set("protocol", "");
      else url.searchParams.set("query", text);
    }
    if (kind === "credentials" && text) {
      // credentials endpoint has no free-text search; filter client-side
    }
    if (kind === "parameters" && source) url.searchParams.set("source", source);
    return fetchJson(url.toString());
  }

  function cell(text, className) {
    var td = document.createElement("td");
    if (className) td.className = className;
    td.textContent = text == null ? "—" : String(text);
    td.title = td.textContent;
    return td;
  }

  function emptyRow(body, colSpan, text) {
    var tr = document.createElement("tr");
    var td = document.createElement("td");
    td.colSpan = colSpan;
    td.textContent = text;
    tr.appendChild(td);
    body.appendChild(tr);
  }

  function renderArtifactRows(panel, kind, data) {
    var body = panel.querySelector('[data-artifact-rows="' + kind + '"]');
    if (!body) return;
    body.textContent = "";
    var items = (data && data.items) || [];
    if (kind === "messages") {
      panel.__messages = items;
      items.forEach(function (item) {
        var tr = document.createElement("tr");
        tr.setAttribute("data-artifact-ordinal", String(item.ordinal));
        tr.tabIndex = 0;
        [item.ordinal, item.protocol, item.source, item.sender || "—",
          item.subject || "—", item.complete ? "complete" : "incomplete",
          item.session_id == null ? "—" : item.session_id].forEach(function (value) {
          tr.appendChild(cell(value));
        });
        body.appendChild(tr);
      });
    } else if (kind === "images") {
      items.forEach(function (item) {
        var tr = document.createElement("tr");
        [item.artifact_id, item.name, item.media_type,
          Number(item.size).toLocaleString() + " B", item.sha256.slice(0, 16) + "…",
          item.complete ? "complete" : "incomplete", item.host || "—"].forEach(function (value) {
          tr.appendChild(cell(value));
        });
        body.appendChild(tr);
      });
    } else if (kind === "credentials") {
      panel.__credentials = items;
      items.forEach(function (item) {
        var tr = document.createElement("tr");
        ["#" + item.ordinal, item.protocol, item.method, item.username || "—",
          item.secret_present ? "hidden" : "none", item.confidence,
          item.session_id == null ? "—" : item.session_id].forEach(function (value) {
          tr.appendChild(cell(value));
        });
        var action = document.createElement("td");
        if (item.secret_present) {
          var button = document.createElement("button");
          button.type = "button";
          button.className = "tree-btn";
          button.textContent = "Hiển thị";
          button.setAttribute("data-reveal-credential", String(item.ordinal));
          action.appendChild(button);
        }
        tr.appendChild(action);
        body.appendChild(tr);
      });
    } else if (kind === "parameters") {
      items.forEach(function (item) {
        var tr = document.createElement("tr");
        [item.ordinal, item.source, item.name, item.value, item.host || "—",
          item.packet].forEach(function (value) {
          tr.appendChild(cell(value));
        });
        body.appendChild(tr);
      });
    } else if (kind === "keywords") {
      items.forEach(function (item) {
        var tr = document.createElement("tr");
        [item.section, item.kind, item.value || "—", item.detail || "—",
          item.packet == null ? "—" : item.packet].forEach(function (value) {
          tr.appendChild(cell(value));
        });
        body.appendChild(tr);
      });
    }
    if (!items.length) {
      emptyRow(body, 8, (data && data.note) || "Không có bản ghi trong mục này.");
    }
    return items;
  }

  function artifactStatus(panel, kind, data) {
    var status = panel.querySelector('[data-artifact-status="' + kind + '"]');
    if (!status) return;
    var total = data && data.total != null ? Number(data.total) : 0;
    var label = total.toLocaleString() + " bản ghi";
    if (data && data.truncated) label += " · results are bounded and may be incomplete.";
    if (!total) label = (data && data.note) || "Không có bản ghi. Mục này trống.";
    status.textContent = label;
  }

  function loadArtifacts(panel, kind) {
    if (panel.__artifactLoaded && kind !== "keywords") return;
    var search = panel.querySelector('[data-artifact-search="' + kind + '"]');
    var source = panel.querySelector('[data-artifact-source="' + kind + '"]');
    var searchText = search ? search.value : "";
    var sourceValue = source ? source.value : "";
    var status = panel.querySelector('[data-artifact-status="' + kind + '"]');
    if (status) status.textContent = "Scanning cleartext traffic…";
    artifactItems(panel, kind, searchText, sourceValue).then(function (data) {
      panel.__artifactLoaded = true;
      renderArtifactRows(panel, kind, data);
      artifactStatus(panel, kind, data);
      if (kind === "messages") renderUnsupported(panel, data);
    }).catch(function (error) {
      if (status) status.textContent = "Quét thất bại: " + error.message;
    });
  }

  function renderUnsupported(panel, data) {
    var status = panel.querySelector('[data-artifact-unsupported="messages"]');
    if (!status) return;
    var entries = (data && data.unsupported) || [];
    if (!entries.length) { status.textContent = ""; return; }
    status.textContent = "Unsupported protocols (not parsed): " + entries.map(function (item) {
      return item.protocol + " (port " + item.port + ": " + item.reason + ")";
    }).join("; ");
  }

  function showMessage(panel, ordinal) {
    var items = panel.__messages || [];
    var item = items.find(function (entry) { return String(entry.ordinal) === String(ordinal); });
    var detail = panel.querySelector('[data-artifact-detail="messages"]');
    if (!item || !detail) return;
    detail.hidden = false;
    panel.querySelector("[data-artifact-detail-title]").textContent =
      (item.subject || item.protocol) + " · " + item.source;
    panel.querySelector("[data-artifact-detail-meta]").textContent =
      "Sender: " + (item.sender || "—") +
      (item.recipients && item.recipients.length ? " · Recipients: " + item.recipients.join(", ") : "") +
      " · " + (item.complete ? "complete" : "incomplete") +
      (item.body_truncated ? " · xem trước nội dung bị cắt" : "") +
      (item.packet != null ? " · from packet " + item.packet : "");
    panel.querySelector("[data-artifact-detail-body]").textContent =
      item.body_preview || "(Không có nội dung capture)";
  }

  function revealCredential(panel, ordinal, button) {
    var base = artifactBase(panel);
    button.disabled = true;
    button.textContent = "…";
    fetchJson(base + "/credentials/" + ordinal + "?confirm=1").then(function (data) {
      var row = button.closest("tr");
      var cellNode = row.querySelector("td:nth-child(5)");
      if (cellNode) cellNode.textContent = data.secret == null ? "(none)" : data.secret;
      button.textContent = "Đã hiển thị";
    }).catch(function (error) {
      button.textContent = "Hiển thị";
      button.disabled = false;
      button.title = error.message;
    });
  }

  function searchKeywords(panel) {
    var input = panel.querySelector("[data-artifact-keyword-input]");
    var status = panel.querySelector('[data-artifact-status="keywords"]');
    var text = input ? input.value.trim() : "";
    if (!text) { if (status) status.textContent = "Enter a keyword to search."; return; }
    var base = artifactBase(panel);
    var url = new URL(base + "/keywords", window.location.origin);
    url.searchParams.set("query", text);
    url.searchParams.set("page_size", "200");
    if (status) status.textContent = "Đang tìm artifact trong capture…";
    fetchJson(url.toString()).then(function (data) {
      renderArtifactRows(panel, "keywords", data);
      if (status) status.textContent = Number(data.total).toLocaleString() +
        " match(es) for \"" + text + "\".";
    }).catch(function (error) {
      if (status) status.textContent = "Tìm kiếm thất bại: " + error.message;
    });
  }

  function initTabs(root) {
    var tabs = Array.from(root.querySelectorAll("[data-analysis-tab]"));
    var panels = Array.from(root.querySelectorAll("[data-analysis-panel]"));
    function activate(tab, focus) {
      var name = tab.getAttribute("data-analysis-tab");
      tabs.forEach(function (item) {
        var selected = item === tab;
        item.setAttribute("aria-selected", selected ? "true" : "false");
        item.tabIndex = selected ? 0 : -1;
      });
      panels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-analysis-panel") !== name;
      });
      if (name === "packets") {
        var packetPanel = root.querySelector('[data-analysis-panel="packets"]');
        packetPanel.dispatchEvent(new Event("pcap:visible"));
      }
      if (name === "files") loadHttpFiles(root.querySelector('[data-analysis-panel="files"]'));
      if (name === "hosts" || name === "flows" || name === "dns" || name === "tls") {
        loadInventory(root.querySelector('[data-analysis-panel="' + name + '"]'), name);
      }
      if (name === "images" || name === "messages" || name === "credentials" || name === "parameters") {
        var artifactPanel = root.querySelector('[data-analysis-panel="' + name + '"]');
        if (artifactPanel) loadArtifacts(artifactPanel, name);
      }
      if (name === "keywords") {
        var keywordInput = root.querySelector("[data-artifact-keyword-input]");
        if (keywordInput) keywordInput.focus();
      }
      if (focus) tab.focus();
    }
    tabs.forEach(function (tab, index) {
      tab.addEventListener("click", function () { activate(tab, false); });
      tab.addEventListener("keydown", function (event) {
        var target = index;
        if (event.key === "ArrowRight" || event.key === "ArrowDown") target = (index + 1) % tabs.length;
        else if (event.key === "ArrowLeft" || event.key === "ArrowUp") target = (index + tabs.length - 1) % tabs.length;
        else if (event.key === "Home") target = 0;
        else if (event.key === "End") target = tabs.length - 1;
        else return;
        event.preventDefault();
        activate(tabs[target], true);
      });
    });
  }

  function showPacket(inspector, number) {
    var base = inspector.getAttribute("data-packets-url");
    var status = inspector.querySelector("[data-packet-status]");
    var follow = inspector.querySelector("[data-follow-stream]");
    inspector.querySelector("[data-packet-title]").textContent = "Gói tin #" + number;
    inspector.querySelector("[data-packet-layers]").textContent = "";
    inspector.querySelector("[data-packet-payload]").textContent = "";
    inspector.querySelector("[data-packet-hex]").textContent = "";
    inspector.querySelector("[data-stream-view]").hidden = true;
    follow.hidden = true;
    status.textContent = "Đang tải gói tin…";
    fetchJson(base + "/" + number).then(function (data) {
      if (inspector.getAttribute("data-current-packet") !== String(number)) return;
      var layers = inspector.querySelector("[data-packet-layers]");
      [{ name: "Frame", fields: { "Frame number": data.number, "Frame length": data.length,
        "Captured length": data.captured_length, "Time (UTC)": data.time || "Unavailable" } }]
        .concat(data.layers).forEach(function (layer) {
        var section = document.createElement("details");
        section.open = true;
        var title = document.createElement("summary");
        title.textContent = layer.name;
        var list = document.createElement("dl");
        Object.keys(layer.fields).forEach(function (key) {
          var term = document.createElement("dt");
          term.textContent = key;
          var value = document.createElement("dd");
          value.textContent = String(layer.fields[key]);
          list.append(term, value);
        });
        section.append(title, list);
        layers.appendChild(section);
      });
      inspector.querySelector("[data-packet-payload]").textContent = data.payload_text || "(Không có payload)";
      inspector.querySelector("[data-packet-hex]").textContent = data.hex_dump || "(Empty frame)";
      status.textContent = (data.time || "Time unavailable") + " · " + data.length + " bytes" +
        (data.display_truncated ? " · showing first 4 KiB" : "") +
        (data.capture_truncated ? " · frame inspection limited to 1 MiB" : "") +
        (data.warning ? " · " + data.warning : "");
      follow.hidden = !data.has_tcp_stream;
      follow.setAttribute("data-follow-number", String(number));
    }).catch(function (error) {
      if (inspector.getAttribute("data-current-packet") === String(number)) status.textContent = error.message;
    });
  }

  function showStream(inspector, number) {
    var view = inspector.querySelector("[data-stream-view]");
    var status = inspector.querySelector("[data-stream-status]");
    var directions = inspector.querySelector("[data-stream-directions]");
    view.hidden = false;
    directions.textContent = "";
    status.textContent = "Reassembling TCP stream…";
    fetchJson(inspector.getAttribute("data-packets-url").replace(/\/packets$/, "/streams") + "/" + number)
      .then(function (data) {
        if (inspector.getAttribute("data-current-packet") !== String(number)) return;
        data.directions.forEach(function (direction) {
          var section = document.createElement("section");
          var title = document.createElement("h4");
          title.textContent = direction.label + (direction.http ? " · HTTP" : "");
          var meta = document.createElement("p");
          meta.className = "muted small-note";
          meta.textContent = direction.packets + " gói tin · " + direction.payload_bytes +
            " byte payload" + (direction.gaps ? " · " + direction.gaps + " gap(s)" : "");
          var content = document.createElement("pre");
          content.className = "packet-data";
          content.textContent = direction.text || "(Không có payload theo chiều này)";
          section.append(title, meta, content);
          directions.appendChild(section);
        });
        status.textContent = data.note + (data.truncated ? " Stream data was limited to 1 MiB per direction." : "");
      }).catch(function (error) {
        if (inspector.getAttribute("data-current-packet") === String(number)) status.textContent = error.message;
      });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var root = document.querySelector("[data-pcap-analysis-url]");
    if (!root) return;
    initTabs(root);
    var filesPanel = root.querySelector('[data-analysis-panel="files"]');
    if (filesPanel) {
      filesPanel.querySelector("[data-http-file-search]").addEventListener("input", function () {
        renderHttpFiles(filesPanel);
      });
      filesPanel.querySelector("[data-http-export]").addEventListener("click", function () {
        exportHttpFiles(filesPanel);
      });
      filesPanel.addEventListener("click", function (event) {
        var row = event.target.closest("[data-http-file-id]");
        if (row) showHttpFile(filesPanel, row.getAttribute("data-http-file-id"));
      });
      filesPanel.addEventListener("keydown", function (event) {
        var row = event.target.closest("[data-http-file-id]");
        if (!row || (event.key !== "Enter" && event.key !== " ")) return;
        event.preventDefault();
        row.click();
      });
    }
    ["hosts", "flows", "dns", "tls"].forEach(function (kind) {
      var panel = root.querySelector('[data-analysis-panel="' + kind + '"]');
      if (!panel) return;
      var search = panel.querySelector('[data-inventory-search]');
      var timer = null;
      search.addEventListener("input", function () {
        clearTimeout(timer);
        timer = setTimeout(function () { loadInventory(panel, kind); }, 300);
      });
    });
    ["images", "messages", "credentials", "parameters"].forEach(function (kind) {
      var panel = root.querySelector('[data-analysis-panel="' + kind + '"]');
      if (!panel) return;
      var search = panel.querySelector('[data-artifact-search="' + kind + '"]');
      var timer = null;
      if (search) {
        search.addEventListener("input", function () {
          clearTimeout(timer);
          timer = setTimeout(function () { panel.__artifactLoaded = false; loadArtifacts(panel, kind); }, 300);
        });
      }
      var source = panel.querySelector('[data-artifact-source="' + kind + '"]');
      if (source) {
        source.addEventListener("change", function () {
          panel.__artifactLoaded = false;
          loadArtifacts(panel, kind);
        });
      }
    });
    var messagesPanel = root.querySelector('[data-analysis-panel="messages"]');
    if (messagesPanel) {
      messagesPanel.addEventListener("click", function (event) {
        var row = event.target.closest("[data-artifact-ordinal]");
        if (row) showMessage(messagesPanel, row.getAttribute("data-artifact-ordinal"));
      });
      messagesPanel.addEventListener("keydown", function (event) {
        var row = event.target.closest("[data-artifact-ordinal]");
        if (!row || (event.key !== "Enter" && event.key !== " ")) return;
        event.preventDefault();
        row.click();
      });
    }
    var credentialsPanel = root.querySelector('[data-analysis-panel="credentials"]');
    if (credentialsPanel) {
      credentialsPanel.addEventListener("click", function (event) {
        var button = event.target.closest("[data-reveal-credential]");
        if (button) revealCredential(credentialsPanel, button.getAttribute("data-reveal-credential"), button);
      });
    }
    var keywordPanel = root.querySelector('[data-analysis-panel="keywords"]');
    if (keywordPanel) {
      keywordPanel.querySelector("[data-artifact-keyword-form]").addEventListener("submit", function (event) {
        event.preventDefault();
        searchKeywords(keywordPanel);
      });
    }
    var inspector = document.querySelector("[data-packet-inspector]");
    if (inspector) {
      document.addEventListener("click", function (event) {
        var inspect = event.target.closest("[data-inspect-packet]");
        if (inspect) {
          var number = inspect.getAttribute("data-inspect-packet");
          document.querySelectorAll("[data-inspect-packet][aria-selected]").forEach(function (row) {
            row.setAttribute("aria-selected", row === inspect ? "true" : "false");
          });
          inspector.setAttribute("data-current-packet", number);
          showPacket(inspector, number);
        }
        var follow = event.target.closest("[data-follow-stream]");
        if (follow) showStream(inspector, follow.getAttribute("data-follow-number"));
      });
      document.addEventListener("keydown", function (event) {
        var row = event.target.closest("[data-inspect-packet]");
        if (!row || (event.key !== "Enter" && event.key !== " ")) return;
        event.preventDefault();
        row.click();
      });
    }
    var status = root.querySelector("[data-analysis-status]");
    fetch(root.getAttribute("data-pcap-analysis-url"), { credentials: "same-origin" })
      .then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok) throw new Error(data.error || "Phân tích thất bại");
          return data;
        });
      })
      .then(function (data) {
        ["packets", "bytes", "duration_seconds", "first_time", "last_time"].forEach(function (key) {
          var field = root.querySelector('[data-analysis-field="' + key + '"]');
          if (!field) return;
          var value = data[key];
          field.textContent = value == null ? "Unavailable" :
            (typeof value === "number" ? value.toLocaleString() : String(value));
        });
        ["protocols", "sources", "destinations", "flows"].forEach(function (key) {
          renderRows(root, key, data[key] || []);
        });
        var capped = root.querySelector("[data-analysis-limit]");
        if (capped) capped.hidden = !data.omitted_groups;
        status.textContent = "Full capture analyzed: " + Number(data.packets).toLocaleString() + " packets.";
      })
      .catch(function (error) {
        status.textContent = "Phân tích thất bại: " + error.message;
        status.classList.add("error");
        showSummaryError(root, "Phân tích thất bại: " + error.message);
      });
  });
})();
