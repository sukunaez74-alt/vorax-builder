(() => {
 "use strict";
 const rootSelector="#landingScreen, #gateScreen, #authScreen, #emailVerificationScreen, #app:not(.admin-portal)";
 const emojiMap=new Map([
  ["⚔️","armas"],["⛩️","lua-abissal"],["☯️","lua-abissal"],["🐉","demonio"],["⚔","armas"],
  ["🌑","lua-abissal"],["🌙","lua-abissal"],["🪐","lua-abissal"],["🎧","headset"],["📦","arquivo-zip"],
  ["📁","arquivo-zip"],["📄","arquivo-zip"],["🔥","bomba"],["🌸","lua-abissal"],["⛩","lua-abissal"],
  ["✨","lua-abissal"],["🏯","lua-abissal"],["🌕","lua-abissal"],["🚗","controle"],["🌃","lua-abissal"],
  ["💗","moedas"],["☯","lua-abissal"],["🗻","lua-abissal"],["💻","laptop"],["🖥️","servidores"],["📋","checklist"],["🛡️","escudo-bz"],["🗄️","servidores"]
 ]);
 const symbolMap=new Map([
  ["✿","lua-abissal"],["✦","mascote-capuz"],["✧","moedas"],["◈","escudo-bz"],["⌘","laptop"],
  ["♢","moedas"],["▣","checklist"],["♫","headset"],["◷","lua-abissal"],["♙","crista-cranio"],
  ["⚑","bomba"],["⌕","buscar"],["⌂","mascote-capuz"],["▤","servidores"],["⌁","lua-abissal"],
  ["⛏","armas"],["⚙","controle"],["▧","arquivo-zip"],["◉","buscar"],["◫","laptop"],["✉","mensagem"],
  ["◇","laptop"],["♜","servidores"],["➤","mensagem"],["♧","demonio"],["☾","lua-abissal"],
  ["▶","controle"],["■","bomba"],["♛","demonio"],["▰","arquivo-zip"],["☰","controle"]
 ]);
 const emojiTokens=[...new Set([...emojiMap.keys(),...symbolMap.keys()])].sort((a,b)=>b.length-a.length);
 const svgMap={"#bz-fox":"mascote-capuz","#bz-bot":"surpreso","#bz-crystal":"moedas","#bz-cat":"demonio","#bz-rocket":"bomba","#bz-shield":"mensagem"};
 const labels={"mascote-capuz":"Mascote Black Zone","demonio":"Demônio violeta","surpreso":"Reação surpresa","bomba":"Bomba BZ","controle":"Controle gamer","arquivo-zip":"Arquivo ZIP","moedas":"Moedas BZ","mensagem":"Mensagem secreta","headset":"Headset","armas":"Armas cruzadas","buscar":"Lupa ocular","lua-abissal":"Lua abissal","laptop":"Notebook BZ","crista-cranio":"Brasão caveira","servidores":"Servidores","checklist":"Checklist","escudo-bz":"Escudo BZ"};
 const names=["mascote-capuz","demonio","surpreso","bomba","controle","arquivo-zip","moedas","mensagem","headset","armas","buscar","lua-abissal","laptop","crista-cranio","servidores","checklist","escudo-bz"];
 function makeEmoji(name,brand=false){
  const safe=names.includes(name)?name:"mascote-capuz";
  const el=document.createElement("span");
  el.className="bz-emoji bz-emoji--"+safe+(brand?" bz-emoji--brand":"");
  el.setAttribute("aria-hidden","true");
  el.title=labels[safe];
  return el;
 }
 function insideNormalApp(el){return !!el&&!!el.closest(rootSelector)&&!el.closest("#app.admin-portal")}
 function replaceTextNode(node){
  const parent=node.parentElement;
  if(!insideNormalApp(parent)||parent.closest("script,style,textarea,input,code,pre,.bz-emoji"))return;
  const value=node.nodeValue||"";
  const exact=value.trim();
  const symbol=symbolMap.get(exact);
  if(symbol&&parent.tagName==="SPAN"&&parent.childNodes.length===1){node.parentNode.replaceChild(makeEmoji(symbol),node);return}
  let hasEmoji=false;
  for(const token of emojiTokens){if(value.includes(token)){hasEmoji=true;break}}
  if(!hasEmoji)return;
  const fragment=document.createDocumentFragment();
  let pos=0;
  while(pos<value.length){
   let found=-1,token=null;
   for(const item of emojiTokens){
    const at=value.indexOf(item,pos);
    if(at!==-1&&(found===-1||at<found||(at===found&&item.length>token.length))){found=at;token=item}
   }
   if(found===-1){fragment.append(document.createTextNode(value.slice(pos)));break}
   if(found>pos)fragment.append(document.createTextNode(value.slice(pos,found)));
   fragment.append(makeEmoji(emojiMap.get(token)||symbolMap.get(token)||"mascote-capuz"));
   pos=found+token.length;
  }
  if(node.parentNode)node.parentNode.replaceChild(fragment,node);
 }
 function scanText(root){
  if(!root)return;
  if(root.nodeType===Node.TEXT_NODE){replaceTextNode(root);return}
  if(root.nodeType!==Node.ELEMENT_NODE&&root!==document)return;
  if(root.nodeType===Node.ELEMENT_NODE&&root.closest("#app.admin-portal"))return;
  const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);
  const nodes=[];
  while(walker.nextNode())nodes.push(walker.currentNode);
  nodes.forEach(replaceTextNode);
 }
 function replaceBrandMarks(scope=document){
  const marks=[];
  if(scope.nodeType===Node.ELEMENT_NODE&&scope.matches(".brand-mark,.site-mark"))marks.push(scope);
  if(scope.querySelectorAll)marks.push(...scope.querySelectorAll(".brand-mark,.site-mark"));
  marks.forEach(mark=>{
   if(mark.closest("#app.admin-portal")||mark.querySelector(".bz-emoji--brand"))return;
   mark.replaceChildren(makeEmoji("mascote-capuz",true));
  });
 }
 function replaceSvgIcons(scope=document){
  const svgs=[];
  if(scope.nodeType===Node.ELEMENT_NODE&&scope.matches("svg.bz-emoji"))svgs.push(scope);
  if(scope.querySelectorAll)svgs.push(...scope.querySelectorAll("svg.bz-emoji"));
  svgs.forEach(svg=>{
   if(svg.closest("#app.admin-portal"))return;
   const use=svg.querySelector("use");
   const href=use?.getAttribute("href")||use?.getAttribute("xlink:href")||"#bz-fox";
   svg.replaceWith(makeEmoji(svgMap[href]||"mascote-capuz"));
  });
 }
 function addEmojiGallery(){
  document.querySelectorAll("#app:not(.admin-portal) .decoration-footnote").forEach(note=>{
   const parent=note.parentElement;
   if(!parent||parent.querySelector(".bz-emoji-gallery"))return;
   const section=document.createElement("section");
   section.className="bz-emoji-gallery";
   const heading=document.createElement("div");
   heading.className="bz-emoji-gallery-heading";
   const strong=document.createElement("strong");
   strong.textContent="Coleção de emojis exclusivos";
   const subtitle=document.createElement("span");
   subtitle.textContent="17 ilustrações originais, sem desenhos repetidos na coleção";
   heading.append(strong,subtitle);
   const grid=document.createElement("div");
   grid.className="bz-emoji-gallery-grid";
   names.forEach(name=>{
    const item=document.createElement("div");
    item.className="bz-emoji-gallery-item";
    item.append(makeEmoji(name));
    const label=document.createElement("span");
    label.textContent=labels[name];
    item.append(label);
    grid.append(item);
   });
   section.append(heading,grid);
   note.insertAdjacentElement("afterend",section);
  });
 }
 function enhance(root=document.body){scanText(root);replaceBrandMarks(root);replaceSvgIcons(root);addEmojiGallery()}
 function start(){
  enhance(document.body);
  const observer=new MutationObserver(records=>{
   for(const record of records){
    if(record.type==="characterData")scanText(record.target);
    for(const node of record.addedNodes){if(node.nodeType===Node.ELEMENT_NODE||node.nodeType===Node.TEXT_NODE)enhance(node)}
   }
  });
  observer.observe(document.body,{subtree:true,childList:true,characterData:true});
 }
 if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start,{once:true});
 else start();
})();