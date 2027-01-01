(function () {
  "use strict";
  var cache = new Map();
  var names = { log: "Dòng log gốc", event: "Sự kiện EVTX", network: "Lưu lượng mạng", file: "Tệp được tham chiếu", artifact: "Bản ghi nguồn" };
  var labels = { source_ip:"IP nguồn", destination_ip:"IP đích", source_port:"Cổng nguồn", destination_port:"Cổng đích", flags:"Cờ TCP", message_type:"ICMP type", message_code:"ICMP code", capture:"Tệp capture", path:"Đường dẫn", filename:"Tên tệp", size:"Kích thước (byte)", sha256:"SHA-256", inode:"Inode / MFT", allocated:"Đã cấp phát", deleted:"Đã xóa", packet_number:"Gói tin", time:"Thời gian UTC", length:"Độ dài (byte)", timestamp_utc:"Thời gian UTC", event_id:"Event ID", record_id:"Record ID", computer:"Máy tính", provider_name:"Provider", user_sid:"SID", event_data:"EventData", channel:"Channel", summary:"Nội dung", a_ip:"IP A", b_ip:"IP B", a_port:"Cổng A", b_port:"Cổng B", protocol:"Giao thức", first_packet:"Packet đầu", last_packet:"Packet cuối", packets:"Số packet", bytes:"Số byte", first_time:"Bắt đầu", last_time:"Kết thúc", session_id:"Phiên kết nối" };
  function el(tag, cls, text) { var n=document.createElement(tag); if(cls)n.className=cls; if(text!==undefined)n.textContent=text; return n; }
  function localUrl(value) { if(typeof value!=="string" || !value.startsWith("/") || value.startsWith("//") || /[\\\r\n]/.test(value))return null; var u=new URL(value,location.origin);return u.origin===location.origin?u.pathname+u.search+u.hash:null; }
  function params(ref) {
    var p=new URLSearchParams();
    ["kind","evidence_id","case_id","entry_id","item_id","inode","record_id","log_id","ordinal","label","process_key","pid","node_id","hive_id","key_id","job_id","view"].forEach(function(k){if(ref[k]!==null&&ref[k]!==undefined)p.set(k,String(ref[k]));});
    if(ref.filters)p.set("filters",JSON.stringify(ref.filters));
    return p;
  }
  function fetchSource(sid,ref) {
    var url="/api/live/sessions/"+encodeURIComponent(sid)+"/artifact/preview?"+params(ref).toString();
    if(cache.has(url))return cache.get(url);
    var promise=fetch(url,{headers:{Accept:"application/json"},cache:"no-store"}).then(async function(r){var d=await r.json();if(!r.ok||d.ok===false)throw new Error((d.error||{}).message||"Không đọc được nguồn");return d;}).catch(function(e){cache.delete(url);throw e;});
    cache.set(url,promise);if(cache.size>150)cache.delete(cache.keys().next().value);return promise;
  }
  function valueText(key,value) {
    if(value===null||value===undefined)return "—";
    if(typeof value==="boolean")return value?"Có":"Không";
    if(typeof value==="object")return JSON.stringify(value,null,2);
    if(typeof value==="number" && /^(first|last)_time$/.test(key))return new Date(value*1000).toISOString();
    return String(value);
  }
  function mount(root, options) {
    var ref=options.ref||{};
    root.classList.add("lr-source");
    var header=el("div","lr-source-head");
    var kind=el("span","lr-source-type","Chứng cứ gốc");
    var title=el("strong","lr-source-title",ref.label||ref.kind||"Nguồn chứng cứ");
    header.append(kind,title);root.append(header);
    if(ref.description)root.append(el("p","lr-source-rationale",ref.description));
    var body=el("div","lr-source-body");body.append(el("p","small-note muted","Chưa mở bản xem trước."));root.append(body);
    var footer=el("div","lr-source-actions");
    var full=el("button","tree-btn","Xem chứng cứ đầy đủ");full.type="button";
    full.onclick=function(){if(options.onOpen)options.onOpen(ref);};footer.append(full);root.append(footer);
    var loaded=false;
    async function load() {
      if(loaded)return;loaded=true; body.replaceChildren(el("p","small-note muted","Đang đọc chứng cứ gốc…"));
      try {
        var data=await fetchSource(options.sessionId,ref);
        if(!root.isConnected)return;
        ref=data.artifact||ref;kind.textContent=names[data.kind]||names.artifact;
        root.dataset.evidenceKind=data.kind;
        title.textContent=data.title||ref.label||ref.kind;
        if(data.locator)header.append(el("span","lr-locator",data.locator));
        body.replaceChildren();
        if(data.kind==="log") {
          var viewport=el("div","lr-log-viewport");viewport.tabIndex=0;
          var table=el("table","lr-log-table"), rows=el("tbody");
          (data.rows||[]).forEach(function(row){
            var tr=el("tr");tr.dataset.line=row.line;
            var cited=data.cited_line && row.line>=data.cited_line && row.line<=data.cited_end;
            if(cited)tr.className="lr-cited-line";
            tr.append(el("th","",String(row.line)),el("td","",row.text+(row.truncated?" … [rút gọn]":"")));rows.append(tr);
          });
          table.append(rows);viewport.append(table);body.append(viewport);
          body.append(el("p","lr-proof-note",data.cited_line?"Dòng tô vàng là vị trí được tham chiếu; các dòng xung quanh cung cấp ngữ cảnh.":"Xem trước đầu tệp. Chưa có vị trí trích dẫn cụ thể."));
        } else {
          var facts=el("dl","lr-source-facts");
          Object.keys(data.fields||{}).slice(0,22).forEach(function(k){
            var text=valueText(k,data.fields[k]);facts.append(el("dt","",labels[k]||k),el("dd","",text.length>1600?text.slice(0,1600)+" … [rút gọn]":text));
          });body.append(facts);
        }
        (data.warnings||[]).forEach(function(w){body.append(el("p","lr-source-warning",w));});
        var url=localUrl(ref.target_url);
        if(url){var link=el("a","tree-btn","Mở nguồn gốc ↗");link.href=url;link.target="_blank";link.rel="noopener";footer.append(link);}
      } catch(e) {
        if(!root.isConnected)return;body.replaceChildren(el("p","lr-source-warning","Chưa đọc được chứng cứ: "+e.message));
        var retry=el("button","tree-btn","Thử đọc lại");retry.type="button";retry.onclick=function(){retry.remove();loaded=false;load();};body.append(retry);
      }
    }
    if("IntersectionObserver" in window) {
      var observer=new IntersectionObserver(function(entries){if(entries.some(function(e){return e.isIntersecting;})){observer.disconnect();load();}},{rootMargin:"200px"});observer.observe(root);
    } else load();
  }
  window.DfirEvidence={mount:mount};
})();
