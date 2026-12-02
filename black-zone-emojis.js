(() => {
  "use strict";
  const rootSelector = "#landingScreen, #gateScreen, #authScreen, #emailVerificationScreen, #app:not(.admin-portal)";
  const emojiMap = new Map([
    ["🐉","demonio"],["⚔️","armas"],["⚔","armas"],
    ["🌑","lua-abissal"],["🌙","lua-abissal"],["🪐","lua-abissal"],
    ["🎧","headset"],["📦","arquivo-zip"],["📁","arquivo-zip"],["📄","arquivo-zip"],["🔥","bomba"]
  ]);
  const matcher = /(⚔️|⚔|🐉|🌑|🌙|🪐|🎧|📦|📁|📄|🔥)/gu;
  const labels = {
    "mascote-capuz":"Mascote Black Zone","demonio":"Demônio violeta","surpreso":"Reação surpresa",
    "bomba":"Bomba roxa","controle":"Controle gamer","arquivo-zip":"Arquivo ZIP","moedas":"Moedas BZ",
    "mensagem":"Mensagem secreta","headset":"Headset","armas":"Armas cruzadas","buscar":"Lupa","lua-abissal":"Lua abissal"
  };
  const names = ["mascote-capuz","demonio","surpreso","bomba","controle","arquivo-zip","moedas","mensagem","headset","armas","buscar","lua-abissal"];

  function makeEmoji(name, brand=false) {
    const el = document.createElement("span");
    el.className = "bz-emoji bz-emoji--" + name + (brand ? " bz-emoji--brand" : "");
    el.setAttribute("role","img");
    el.setAttribute("aria-label",labels[name] || "Emoji Black Zone");
    el.title = labels[name] || "Emoji Black Zone";
    return el;
  }

  function replaceTextNode(node) {
    const parent = node.parentElement;
    if (!parent || parent.closest("script,style,textarea,input,code,pre,.bz-emoji")) return;
    if (parent.closest("#app.admin-portal") || !parent.closest(rootSelector)) return;
    const value = node.nodeValue || "";
    if (!matcher.test(value)) { matcher.lastIndex = 0; return; }
    matcher.lastIndex = 0;
    const fragment = document.createDocumentFragment();
    let last = 0;
    for (const match of value.matchAll(matcher)) {
      if (match.index > last) fragment.append(document.createTextNode(value.slice(last,match.index)));
      const name = emojiMap.get(match[0]);
      if (name) fragment.append(makeEmoji(name));
      else fragment.append(document.createTextNode(match[0]));
      last = match.index + match[0].length;
    }
    if (last < value.length) fragment.append(document.createTextNode(value.slice(last)));
    node.parentNode.replaceChild(fragment,node);
  }

  function scanText(root) {
    if (!root) return;
    if (root.nodeType === Node.TEXT_NODE) { replaceTextNode(root); return; }
    if (root.nodeType !== Node.ELEMENT_NODE && root !== document) return;
    if (root.nodeType === Node.ELEMENT_NODE && root.closest("#app.admin-portal")) return;
    const walker = document.createTreeWalker(root,NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach(replaceTextNode);
  }

  function replaceBrandMarks(scope=document) {
    const marks = [];
    if (scope.nodeType === Node.ELEMENT_NODE && scope.matches(".brand-mark,.site-mark")) marks.push(scope);
    if (scope.querySelectorAll) marks.push(...scope.querySelectorAll(".brand-mark,.site-mark"));
    marks.forEach(mark => {
      if (mark.closest("#app.admin-portal") || mark.querySelector(".bz-emoji--brand")) return;
      mark.replaceChildren(makeEmoji("mascote-capuz",true));
    });
  }

  function addEmojiGallery() {
    document.querySelectorAll("#app:not(.admin-portal) .decoration-footnote").forEach(note => {
      const parent = note.parentElement;
      if (!parent || parent.querySelector(".bz-emoji-gallery")) return;
      const section = document.createElement("section");
      section.className = "bz-emoji-gallery";
      const heading = document.createElement("div");
      heading.className = "bz-emoji-gallery-heading";
      const strong = document.createElement("strong");
      strong.textContent = "Emojis exclusivos BLACK ZONE";
      const small = document.createElement("span");
      small.textContent = "Arte original criada para a decoração do Estúdio";
      heading.append(strong,small);
      const grid = document.createElement("div");
      grid.className = "bz-emoji-gallery-grid";
      names.forEach(name => {
        const item = document.createElement("div");
        item.className = "bz-emoji-gallery-item";
        item.append(makeEmoji(name));
        const caption = document.createElement("span");
        caption.textContent = labels[name];
        item.append(caption);
        grid.append(item);
      });
      section.append(heading,grid);
      note.insertAdjacentElement("afterend",section);
    });
  }

  function enhance(root=document.body) {
    scanText(root);
    replaceBrandMarks(root);
    addEmojiGallery();
  }

  const start = () => {
    enhance(document.body);
    const observer = new MutationObserver(records => {
      for (const record of records) {
        if (record.type === "characterData") scanText(record.target);
        for (const node of record.addedNodes) {
          if (node.nodeType === Node.ELEMENT_NODE || node.nodeType === Node.TEXT_NODE) enhance(node);
        }
      }
    });
    observer.observe(document.body,{subtree:true,childList:true,characterData:true});
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded",start,{once:true});
  else start();
})();