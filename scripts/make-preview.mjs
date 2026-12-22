// Builds preview-redesign.html: the real UI with a mocked API + fake data.
// Run: node scripts/make-preview.mjs   (nothing is deployed)
import worker from "../src/worker.js";
import { writeFileSync } from "node:fs";

const res = await worker.fetch(new Request("https://mail.outlooka.shop/"), {
  DB: { prepare: () => ({ bind() { return this; }, async first() { return null; }, async all() { return { results: [] }; }, async run() { return { meta: {} }; } }) },
});
let html = await res.text();

const mock = `
<div style="background:#b45309;color:#fff;text-align:center;padding:10px 14px;font-weight:800;font-family:system-ui">
  👀 معاينة بس — بيانات وهمية، ده مش الموقع الحي. جرّب تدوس على أي رسالة: هتفتح في مكانها من تحت، وقفلها هيرجعك لنفس مكانك.
  بعد 15 ثانية هتوصل «رسالة وهمية» عشان تشوف التنبيه. وجرّب من الإعدادات تفعيل الإشعارات والإشعار التجريبي (محاكاة).
</div>
<script>
(function(){
  var now=Date.now();
  var me={id:1,username:"admin",role:"admin",quota:-1};
  var addresses=[
    {address:"karen5076@outlooka.shop",label:"أوبر",count:3,owner_username:"admin"},
    {address:"alan9422@outlooka.shop",label:"أمازون",count:2,owner_username:"admin"},
    {address:"susan3310@outlooka.shop",label:"",count:1,owner_username:"admin"}
  ];
  var messages=[
    {id:6,sender:"Uber <noreply@uber.com>",recipient:"karen5076@outlooka.shop",recipient_label:"أوبر",
     subject:"Do not share: 5376",code:"5376",preview:"Your Uber code is 5376. Do not share it with anyone.",
     body_text:"Your Uber code is 5376.\\n\\nDo not share this code with anyone. Uber will never ask for it.",
     received_at:now-2*60000,owner_username:"admin",translated_text:""},
    {id:5,sender:"Amazon <auto-confirm@amazon.com>",recipient:"alan9422@outlooka.shop",recipient_label:"أمازون",
     subject:"Your Amazon verification code",code:"482913",preview:"482913 is your Amazon verification code.",
     body_text:"Hello,\\n\\n482913 is your Amazon verification code. It expires in 10 minutes.",
     received_at:now-9*60000,owner_username:"admin",translated_text:""},
    {id:4,sender:"Google <no-reply@google.com>",recipient:"karen5076@outlooka.shop",recipient_label:"أوبر",
     subject:"Security alert",code:"",preview:"A new sign-in to your account was detected.",
     body_text:"A new sign-in to your account was detected on a new device. If this was you, ignore this message.",
     received_at:now-35*60000,owner_username:"admin",translated_text:""},
    {id:3,sender:"Netflix <info@netflix.com>",recipient:"susan3310@outlooka.shop",recipient_label:"",
     subject:"Your Netflix household code",code:"991204",preview:"Enter this code to confirm your household: 991204",
     body_text:"Enter this code to confirm your Netflix household: 991204",
     received_at:now-2*3600000,owner_username:"admin",translated_text:""},
    {id:2,sender:"Uber <noreply@uber.com>",recipient:"karen5076@outlooka.shop",recipient_label:"أوبر",
     subject:"Do not share: 1188",code:"1188",preview:"Your Uber code is 1188.",
     body_text:"Your Uber code is 1188. Do not share it.",
     received_at:now-5*3600000,owner_username:"admin",translated_text:""},
    {id:1,sender:"Shop <orders@shop.example>",recipient:"alan9422@outlooka.shop",recipient_label:"أمازون",
     subject:"Order 123456 confirmed",code:"",preview:"Thanks for your order. Total $42.00",
     body_text:"Thanks for your order 123456. Total $42.00. Delivery in 3 days.",
     received_at:now-26*3600000,owner_username:"admin",translated_text:""}
  ];
  var users=[
    {id:1,username:"admin",role:"admin",quota:-1,disabled:0,address_count:3},
    {id:2,username:"demo-user",role:"user",quota:50,disabled:0,address_count:1}
  ];
  var savedNumbers=[
    {id:1,number:"12543207595",country_slug:"US",country_name:"United States",label:"رقمي الأساسي",
     status:"saved",latest_code:"0780",last_message_at_text:"2 minutes ago",owner_username:"admin"},
    {id:2,number:"447700900123",country_slug:"United-Kingdom",country_name:"United Kingdom",label:"",
     status:"used",latest_code:"",last_message_at_text:"1 hour ago",owner_username:"admin"}
  ];
  var numMessages=[
    {sender:"Uber",text:"Your Uber code is 0780",code:"0780",time_text:"2 minutes ago"},
    {sender:"WhatsApp",text:"Your WhatsApp code: 481-920",code:"481920",time_text:"20 minutes ago"}
  ];
  // fake incoming message to demo the arrival alert
  setTimeout(function(){
    messages.unshift({id:99,sender:"Uber <noreply@uber.com>",recipient:"karen5076@outlooka.shop",
      recipient_label:"أوبر",subject:"Do not share: 7778",code:"7778",
      preview:"Your Uber code is 7778.",body_text:"Your Uber code is 7778. Do not share it.",
      received_at:Date.now(),owner_username:"admin",translated_text:""});
    if(fakeSub)showFakeNotification("📩 رسالة جديدة — RDB",
      "Uber <noreply@uber.com>\\nإلى: karen5076@outlooka.shop"+(pushShowCode?"\\nالكود: 7778":""));
  },15000);

  // --- push simulation (preview only) ---
  var fakeSub=null, pushShowCode=false;
  function showFakeNotification(title,body){
    var old=document.getElementById("fakePush"); if(old)old.remove();
    var el=document.createElement("div");
    el.id="fakePush";
    el.style.cssText="position:fixed;top:calc(10px + env(safe-area-inset-top));inset-inline:10px;z-index:999;"+
      "background:rgba(40,44,48,.82);color:#fff;border-radius:24px;padding:13px 16px;"+
      "backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);box-shadow:0 16px 40px rgba(0,0,0,.45);"+
      "font-family:system-ui;cursor:pointer;direction:rtl;text-align:right;"+
      "transform:translateY(-140%);transition:transform .45s cubic-bezier(.22,1.25,.36,1)";
    el.innerHTML='<div style="display:flex;gap:10px;align-items:flex-start">'+
      '<div style="flex:0 0 38px;width:38px;height:38px;border-radius:10px;background:linear-gradient(145deg,#20e38a,#0a9d5c);'+
      'display:flex;align-items:center;justify-content:center;font-size:19px">⚡</div>'+
      '<div style="flex:1;min-width:0"><div style="display:flex;justify-content:space-between;gap:8px">'+
      '<b style="font-size:14.5px">'+title+'</b><span style="opacity:.65;font-size:12px">الآن · معاينة</span></div>'+
      '<div style="font-size:14px;line-height:1.55;white-space:pre-line;opacity:.92">'+body+'</div></div></div>';
    el.onclick=function(){el.remove(); if(window.openMessage)openMessage(6);};
    document.body.appendChild(el);
    requestAnimationFrame(function(){el.style.transform="translateY(0)"});
    setTimeout(function(){el.style.transform="translateY(-140%)";setTimeout(function(){el.remove()},500)},6500);
  }
  window.Notification={permission:"default",
    requestPermission:function(){window.Notification.permission="granted";return Promise.resolve("granted")}};
  window.PushManager=function(){};
  var fakeReg={
    pushManager:{
      getSubscription:function(){return Promise.resolve(fakeSub)},
      subscribe:function(){
        fakeSub={endpoint:"https://push.example.com/preview-device",
          toJSON:function(){return{endpoint:fakeSub.endpoint,keys:{p256dh:"preview",auth:"preview"}}},
          unsubscribe:function(){fakeSub=null;return Promise.resolve(true)}};
        return Promise.resolve(fakeSub);
      }
    }
  };
  try{
    Object.defineProperty(navigator,"serviceWorker",{configurable:true,value:{
      register:function(){return Promise.resolve(fakeReg)},
      ready:Promise.resolve(fakeReg)
    }});
  }catch(e){}

  function json(data,status){
    return Promise.resolve(new Response(JSON.stringify(data),
      {status:status||200,headers:{"content-type":"application/json"}}));
  }
  var realFetch=window.fetch.bind(window);
  window.fetch=function(url,opts){
    opts=opts||{};
    var u=String(url), method=(opts.method||"GET").toUpperCase();
    var body={}; try{body=JSON.parse(opts.body||"{}")}catch(e){}
    if(u.indexOf("/api/")!==0) return realFetch(url,opts);
    var path=u.split("?")[0], qs=new URLSearchParams(u.split("?")[1]||"");
    if(path==="/api/me") return json({user:me});
    if(path==="/api/login") return json({user:me});
    if(path==="/api/logout") return json({ok:true});
    if(path==="/api/dashboard") return json({
      stats:{my_messages:messages.length,my_addresses:addresses.length,messages_today:3,
        total_users:2,total_addresses:addresses.length,total_messages:messages.length},
      latest_address:addresses[0]&&addresses[0].address,
      recent:messages.slice(0,5)});
    if(path==="/api/messages"&&method==="GET"){
      var list=messages.slice();
      if(qs.get("address")) list=list.filter(function(m){return m.recipient===qs.get("address")});
      if(qs.get("q")){var q=qs.get("q").toLowerCase();
        list=list.filter(function(m){return (m.subject+m.sender+m.body_text).toLowerCase().includes(q)})}
      var lim=Number(qs.get("limit"))||100;
      return json({messages:list.slice(0,lim),groups:{admin:list.length},has_more:list.length>lim});
    }
    var mm=path.match(/^\\/api\\/messages\\/(\\d+)(\\/translate)?$/);
    if(mm){
      var msg=messages.find(function(m){return m.id===Number(mm[1])});
      if(!msg) return json({error:"الرسالة مش موجودة"},404);
      if(mm[2]){msg.translated_text="ترجمة وهمية للمعاينة: "+msg.body_text;return json({translated_text:msg.translated_text})}
      if(method==="DELETE"){messages=messages.filter(function(m){return m.id!==msg.id});return json({ok:true})}
      return json({message:msg});
    }
    if(path==="/api/addresses"&&method==="GET") return json({addresses:addresses});
    if(path==="/api/addresses/generate"){
      var names=["emma","liam","olivia","noah","ava","mason","sophia","lucas"];
      var addr=names[Math.floor(Math.random()*names.length)]+(1000+Math.floor(Math.random()*9000))+"@outlooka.shop";
      addresses.unshift({address:addr,label:"",count:0,owner_username:"admin"});
      return json({address:addr});
    }
    if(path==="/api/addresses"&&method==="POST"){
      var a=body.address.includes("@")?body.address:body.address+"@outlooka.shop";
      addresses.unshift({address:a,label:"",count:0,owner_username:"admin"});
      return json({address:a});
    }
    var am=path.match(/^\\/api\\/addresses\\/(.+)$/);
    if(am){
      var target=decodeURIComponent(am[1]);
      var row=addresses.find(function(x){return x.address===target});
      if(method==="PATCH"&&row){row.label=body.label||"";return json({ok:true,address:target,label:row.label})}
      if(method==="DELETE"){addresses=addresses.filter(function(x){return x.address!==target});return json({ok:true})}
    }
    if(path==="/api/users"&&method==="GET") return json({users:users});
    if(path==="/api/users"&&method==="POST"){
      users.push({id:users.length+1,username:body.username,role:"user",quota:body.quota||50,disabled:0,address_count:0});
      return json({user:users[users.length-1]},201);
    }
    if(path==="/api/settings") return json({forward_enabled:true,retention:10});
    if(path==="/api/push/config") return json({enabled:true,public_key:"preview-key"});
    if(path==="/api/push/subscribe"){
      if(method==="PATCH")pushShowCode=!!body.show_code;
      if(method==="POST")pushShowCode=!!body.show_code;
      return json({ok:true,show_code:pushShowCode});
    }
    if(path==="/api/push/unsubscribe") return json({ok:true});
    if(path==="/api/push/test"){
      setTimeout(function(){showFakeNotification("🔔 إشعارات RDB شغالة",
        "كده هتوصلك إشعارات لما تيجي رسالة جديدة حتى والموقع مقفول.")},600);
      return json({ok:true,sent:1});
    }
    if(path==="/api/change-password") return json({ok:true});
    if(path==="/api/numbers/countries") return json({countries:[
      {slug:"US",name:"United States",count:169},{slug:"United-Kingdom",name:"United Kingdom",count:2658},
      {slug:"Canada",name:"Canada",count:101},{slug:"Netherlands",name:"Netherlands",count:1959}]});
    if(path==="/api/numbers/browse") return json({numbers:[
      {number:"12543207595",latest_code:"0780",last_message_at_text:"2 minutes ago"},
      {number:"12543207596",latest_code:"",last_message_at_text:"10 minutes ago"},
      {number:"12543207570",latest_code:"5521",last_message_at_text:"1 hour ago"}],page:1,has_next:true});
    if(path==="/api/numbers/messages") return json({valid:true,messages:numMessages,page:1,has_next:false});
    if(path==="/api/numbers/saved"&&method==="GET") return json({numbers:savedNumbers});
    if(path==="/api/numbers/saved"&&method==="POST"){
      var sn={id:Date.now(),number:body.number,country_slug:body.slug,country_name:body.name||body.slug,
        label:body.label||"",status:body.status||"saved",latest_code:"",last_message_at_text:"",owner_username:"admin"};
      savedNumbers.unshift(sn);return json({number:sn});
    }
    var sm=path.match(/^\\/api\\/numbers\\/saved\\/(\\d+)$/);
    if(sm){
      var n=savedNumbers.find(function(x){return x.id===Number(sm[1])});
      if(method==="DELETE"){savedNumbers=savedNumbers.filter(function(x){return x.id!==Number(sm[1])});return json({ok:true})}
      if(n){if(body.label!==undefined)n.label=body.label;if(body.status)n.status=body.status;return json({number:n})}
    }
    if(path==="/api/numbers/generate") return json({candidates:[
      {number:"12543207571",latest_code:"5521",last_message_at_text:"5 minutes ago"},
      {number:"12543207566",latest_code:"",last_message_at_text:"30 minutes ago"}],blocked:[]});
    if(path==="/api/numbers/refresh") return json({checked:2,updates:[]});
    if(path==="/api/numbers/translate") return json({translated_text:"ترجمة وهمية: "+(body.text||"")});
    return json({ok:true});
  };
})();
</script>`;

html = html.replace(/<body[^>]*>/, (m) => m + mock);
html = html.replace("<title>", "<title>معاينة — ");
writeFileSync(new URL("../preview-redesign.html", import.meta.url), html);
console.log("preview-redesign.html written", html.length, "bytes");
