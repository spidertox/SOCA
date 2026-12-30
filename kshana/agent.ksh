# SOCA agent — SpiderTox Labs Open Computer Agent (KSHANA decision loop)
#
# Dimag yahan hai (KSHANA), haath Rust soca-server + Android
# Accessibility Service ke paas. Loop har step par:
#   observe (GET /observe) -> policy mirror check -> decide (rule-based
#   state machine) -> POST /action -> result -> repeat.
# Server hi authoritative policy hai; yahan ka mirror sirf jaldi rukne
# aur approval note print karne ke liye hai (banking app me ghusna hi
# nahi, Send/OTP par approval ki chetaavni pehle se).
#
# Chalana:
#   kshana run agent.ksh -- "send message to Shiv on WhatsApp"
#   SOCA_URL=http://127.0.0.1:8765 SOCA_MESSAGE="namaste" \
#     kshana run agent.ksh -- "send message to Shiv"
#
# Env:
#   SOCA_TASK         task text (argv na ho to; argv jeet-ta hai)
#   SOCA_URL          server base URL. UNSET = dry-run: koi network
#                     nahi, simulated observation par action JSON
#                     print hota hai. Live ke liye set karo, aam taur
#                     par http://127.0.0.1:8765 (soca-server default).
#   SOCA_TOKEN        set ho to har request me X-SOCA-Token header
#   SOCA_MESSAGE      bhejna wala message (warna task ke "..." se,
#                     warna default namaste)
#   SOCA_CHAT         chat ka naam (warna task ke "to <naam>" se,
#                     warna "Shiv")
#   SOCA_APP          target package override (warna task ke keyword
#                     se: whatsapp/telegram/signal/chrome/...)
#   SOCA_PLANNER      "rule" (default) ya "model" (live server ke
#                     POST /plan se Rust LLM planner call karta hai)
#   SOCA_MAX_STEPS    step cap, default 20
#   SOCA_AUTO_APPROVE "1" ho to 409 needs_approval par khud
#                     POST /approve kar deta hai (sirf test/demo;
#                     asli phone par user ka Approve tap chahiye)
#
# Output: stdout par audit JSONL, har line ek JSON object
# (start/observe/policy/action/result/approval/stop).
# Exit code: 0 done, 1 transport/observe fail, 2 policy deny,
# 3 approval pending, 4 repeated observation, 5 action fail x2,
# 6 max steps.

%Cfgs{base:s,token:s,dry:b,auto:b,max:i,planner:s}

# ---------- policy mirror (soca-core policy.rs ki parchaai) ----------

#pure
$blocked_pkg(pkg:s):b{
  frags:=["bank","banking","upi","wallet","authenticator","passwordmanager","password_manager","keychain","vault","otp","paytm","phonepe","google.android.apps.nbu.paisa","bhim","gpay","amazonpay","mobikwik","freecharge","cred","razorpay","paypal","1password","lastpass","bitwarden","keepass","authy","andotp","microsoft.authenticator","google.android.apps.authenticator2","sbi","hdfc","icici","axis","kotak","pnb","canara","baroda","idfc","yesbank","indusind","federal","rbl","bandhan","au.bank","unionbank","bankofindia","centralbank","iob","ucobank","psb"]
  p:=lo(pkg)
  @f:frags{?has(p,f){^true}}
  ^false
}

#pure
$risky_label(label:s):b{
  words:=["send","pay","submit","delete","remove","confirm payment","place order","transfer","withdraw","checkout","buy now","confirm order","erase","format","uninstall","bhejo","bhugtan"]
  l:=lo(label)
  @w:words{?has(l,w){^true}}
  ^false
}

# OTP/PIN (4-8 digit) ya lamba mixed secret-jaisa text.
#pure
$secret_like(t:s):b{
  s:=tr(t)
  n:=|s|
  ?n>=4&&n<=8{
    all_digit:=true
    @i:0..n-1{
      c:=ord(s[i])
      ?c<48||c>57{all_digit:=false}
    }
    ?all_digit{^true}
  }
  ?n>=10&&!has(s," "){
    has_digit:=false
    has_alpha:=false
    has_sym:=false
    @i:0..n-1{
      c:=ord(s[i])
      ?c>=48&&c<=57{has_digit:=true}
      ?(c>=65&&c<=90)||(c>=97&&c<=122){has_alpha:=true}
      ?!(c>=48&&c<=57)&&!(c>=65&&c<=90)&&!(c>=97&&c<=122){has_sym:=true}
    }
    ^has_digit&&has_alpha&&has_sym
  }
  ^false
}

# ---------- action JSON builders ----------

#pure
$act_open(pkg:s):s{^"{\"kind\":\"open_app\",\"package\":\""+jesc(pkg)+"\"}"}
#pure
$act_tap(id:s):s{^"{\"kind\":\"tap_control\",\"id\":\""+jesc(id)+"\"}"}
#pure
$act_type(t:s):s{^"{\"kind\":\"type_text\",\"text\":\""+jesc(t)+"\"}"}
#pure
$act_done(s:s):s{^"{\"kind\":\"done\",\"summary\":\""+jesc(s)+"\"}"}
# ---------- observation helpers ----------

# Control dhundo: pehle exact text match, phir contains.
# need_click / need_edit filter. Na mile to "".
#pure
$find_ctrl(obs:s,needle:s,need_click:b,need_edit:b):s{
  cs:=jarr(obs,"controls")
  ndl:=lo(needle)
  @pass:0..1{
    @c:cs{
      ?!need_click||jget(c,"clickable")=="true"{
        ?!need_edit||jget(c,"editable")=="true"{
          t:=lo(jget(c,"text"))
          ?pass==0&&t==ndl{^jget(c,"id")}
          ?pass==1&&has(t,ndl){^jget(c,"id")}
        }
      }
    }
  }
  ^""
}

#pure
$find_editable(obs:s):s{
  @c:jarr(obs,"controls"){
    ?jget(c,"editable")=="true"{^jget(c,"id")}
  }
  ^""
}

#pure
$find_risky_ctrl(obs:s):s{
  @c:jarr(obs,"controls"){
    ?jget(c,"clickable")=="true"&&risky_label(jget(c,"text")){^jget(c,"id")}
  }
  ^""
}

#pure
$ctrl_text(obs:s,id:s):s{
  @c:jarr(obs,"controls"){
    ?jget(c,"id")==id{^jget(c,"text")}
  }
  ^""
}

# Generic task: screen par aisa clickable control jiska text task me
# aata ho (jaise task "open settings" aur control "Settings").
#pure
$find_task_ctrl(obs:s,task:s):s{
  lt:=lo(task)
  @c:jarr(obs,"controls"){
    t:=lo(jget(c,"text"))
    ?jget(c,"clickable")=="true"&&|t|>=4&&has(lt,t){^jget(c,"id")}
  }
  ^""
}

# ---------- task parsing ----------

#pure
$app_for_task(task:s):s{
  t:=lo(task)
  ?has(t,"telegram"){^"org.telegram.messenger"}
  ?has(t,"signal"){^"org.thoughtcrime.securesms"}
  ?has(t,"whatsapp"){^"com.whatsapp"}
  ?has(t,"chrome")||has(t,"browser"){^"com.android.chrome"}
  ?has(t,"youtube"){^"com.google.android.youtube"}
  ?has(t,"settings"){^"com.android.settings"}
  ?has(t,"maps"){^"com.google.android.apps.maps"}
  ^""
}

#pure
$is_messaging(task:s):b{
  t:=lo(task)
  words:=["message","msg","bhejo","chat","whatsapp","telegram","signal"]
  @w:words{?has(t,w){^true}}
  ^false
}

# "send message to Shiv ..." -> "Shiv". Na mile to "".
#pure
$chat_from_task(task:s):s{
  parts:=sp(task," ")
  @i:0..|parts|-2{
    ?lo(parts[i])=="to"{
      name:=parts[i+1]
      ~|name|>0&&(suf(name,",")||suf(name,".")||suf(name,"!")){
        name:=name[0:|name|-1]
      }
      ^name
    }
  }
  ^""
}

# Task ke pehle "..." ke andar wala hissa. Na mile to "".
#pure
$quoted_from_task(task:s):s{
  parts:=sp(task,"\"")
  ?|parts|>=3{^parts[1]}
  ^""
}

# ---------- decide: rule-based state machine ----------
# messaging state: 0=start 1=app khula, chat dhundo 2=chat khula,
#   message box tap karo 3=type karo 4=Send tap karo 5=done
# generic state:   0=app kholo 1=task se milta control tap karo 2=done

#pure
$decide(obs:s,state:i,mode:s,task:s,app:s,chat:s,msg:s):s{
  pkg:=jget(obs,"package")
  ?blocked_pkg(pkg){
    ^act_done("blocked app foreground me hai ("+pkg+"), policy deny, ruk gaya")
  }
  ?mode=="generic"{
    ?state==0{
      ?app==""{^act_done("generic task ke liye koi app/rule match nahi hua: "+task)}
      ?blocked_pkg(app){^act_done("target app blocked hai, nahi kholunga: "+app)}
      ^act_open(app)
    }
    ?state==1{
      id:=find_task_ctrl(obs,task)
      ?id!=""{^act_tap(id)}
      ^act_done("app khul gaya ("+pkg+"), aage ka rule nahi mila")
    }
    ^act_done("generic task ka step pura ho gaya")
  }
  ?state==0{
    ?blocked_pkg(app){^act_done("target app blocked hai, nahi kholunga: "+app)}
    ^act_open(app)
  }
  ?pkg!=app{^act_open(app)}
  ?state==1{
    id:=find_ctrl(obs,chat,true,false)
    ?id!=""{^act_tap(id)}
    ed:=find_editable(obs)
    ?ed!=""&&find_ctrl(obs,"send",true,false)!=""{^act_tap(ed)}
    ^act_done("chat nahi mila screen par: "+chat)
  }
  ?state==2{
    ed:=find_editable(obs)
    ?ed!=""{^act_tap(ed)}
    ^act_type(msg)
  }
  ?state==3{^act_type(msg)}
  ?state==4{
    id:=find_ctrl(obs,"send",true,false)
    ?id==""{id:=find_ctrl(obs,"bhejo",true,false)}
    ?id==""{id:=find_risky_ctrl(obs)}
    ?id!=""{^act_tap(id)}
    ^act_done("Send button nahi mila, message type ho gaya par bheja nahi")
  }
  ^act_done("message bhej diya "+chat+" ko: "+msg)
}

# Action kamyaab hone par agla state.
#pure
$next_state(mode:s,state:i,kind:s):i{
  ?kind=="done"{^99}
  ?mode=="generic"{
    ?kind=="open_app"{^1}
    ^2
  }
  ?kind=="open_app"{
    ?state==0{^1}
    ^state
  }
  ?kind=="type_text"{^4}
  ?kind=="tap_control"{
    ?state==1{^2}
    ?state==2{^3}
    ?state==4{^5}
    ^state
  }
  ^state
}

# ---------- audit JSONL ----------

#needs Stdio
$audit(event:s,step:i,extra:s){
  line:="{\"event\":\""+event+"\",\"step\":"+ts(step)
  ?extra!=""{line+= ","+extra}
  line+="}"
  !line
}

#pure
$q(s:s):s{^"\""+jesc(s)+"\""}

# ---------- HTTP transport (dry-run = simulated phone) ----------

#pure
$headers(cfg:Cfgs):as{
  h:as:=["Content-Type: application/json"]
  ?cfg.token!=""{h<<"X-SOCA-Token: "+cfg.token}
  ^h
}

# Dry-run ki nakli screen, state ke hisaab se.
#pure
$sim_obs(state:i,mode:s,app:s,chat:s):s{
  ?state==0{
    ^"{\"package\":\"com.android.launcher\",\"activity\":\".Launcher\",\"controls\":[{\"id\":\"c1\",\"text\":\"WhatsApp\",\"class\":\"android.widget.TextView\",\"clickable\":true,\"editable\":false},{\"id\":\"c2\",\"text\":\"Chrome\",\"class\":\"android.widget.TextView\",\"clickable\":true,\"editable\":false}],\"screenshot_b64\":\"\"}"
  }
  ?mode=="generic"{
    ^"{\"package\":\""+jesc(app)+"\",\"activity\":\".MainActivity\",\"controls\":[{\"id\":\"c1\",\"text\":\"Open\",\"class\":\"android.widget.Button\",\"clickable\":true,\"editable\":false},{\"id\":\"c2\",\"text\":\"Settings\",\"class\":\"android.widget.TextView\",\"clickable\":true,\"editable\":false}],\"screenshot_b64\":\"\"}"
  }
  ?state==1{
    ^"{\"package\":\""+jesc(app)+"\",\"activity\":\".MainActivity\",\"controls\":[{\"id\":\"c1\",\"text\":\""+jesc(chat)+"\",\"class\":\"android.widget.TextView\",\"clickable\":true,\"editable\":false},{\"id\":\"c2\",\"text\":\"Dusra Chat\",\"class\":\"android.widget.TextView\",\"clickable\":true,\"editable\":false}],\"screenshot_b64\":\"\"}"
  }
  ^"{\"package\":\""+jesc(app)+"\",\"activity\":\".Conversation\",\"controls\":[{\"id\":\"c0\",\"text\":\""+jesc(chat)+"\",\"class\":\"android.widget.TextView\",\"clickable\":false,\"editable\":false},{\"id\":\"c2\",\"text\":\"Message\",\"class\":\"android.widget.EditText\",\"clickable\":true,\"editable\":true},{\"id\":\"c3\",\"text\":\"Send\",\"class\":\"android.widget.ImageButton\",\"clickable\":true,\"editable\":false}],\"screenshot_b64\":\"\"}"
}

#needs Net Stdio
$get_obs(cfg:Cfgs,state:i,mode:s,app:s,chat:s):s{
  ?cfg.dry{^sim_obs(state,mode,app,chat)}
  tries:=0
  obs:=""
  ~tries<3&&obs==""{
    ?tries>0{slp(400)}
    obs:=hgeth(cfg.base+"/observe",headers(cfg))
    tries+=1
  }
  ^obs
}

#needs Net Stdio
$post(cfg:Cfgs,path:s,json:s):s{
  ?cfg.dry{^"{\"ok\":true,\"message\":\"dry-run, server ko nahi bheja\",\"output\":\"\"}"}
  ^hposth(cfg.base+path,json,headers(cfg))
}

#needs Net Stdio
$plan_remote(cfg:Cfgs,task:s,obs:s,step:i,hist_items:as):s{
  req:="{\"task\":"+q(task)+",\"observation\":"+obs+",\"history\":["+jn(hist_items,",")+"],\"step\":"+ts(step)+",\"max_steps\":"+ts(cfg.max)+"}"
  resp:=post(cfg,"/plan",req)
  ?resp==""||!js(resp){^""}
  ?jget(resp,"ok")!="true"{^""}
  ^jget(resp,"action_json")
}

# ---------- main loop ----------

#needs Net Stdio Env
$main():v{
  task:=jn(args()," ")
  ?tr(task)==""{task:=env("SOCA_TASK")}
  ?tr(task)==""{task:="send message to Shiv on WhatsApp"}

  base:=tr(env("SOCA_URL"))
  ~|base|>0&&suf(base,"/"){base:=base[0:|base|-1]}
  max_steps:=ti(env("SOCA_MAX_STEPS"))
  ?max_steps<=0{max_steps:=20}
  planner:=lo(tr(env("SOCA_PLANNER")))
  ?planner==""{planner:="rule"}
  cfg:=Cfgs{base,env("SOCA_TOKEN"),base=="",env("SOCA_AUTO_APPROVE")=="1",max_steps,planner}

  mode:="generic"
  ?is_messaging(task)||env("SOCA_MESSAGE")!=""{mode:="messaging"}
  app:=env("SOCA_APP")
  ?app==""{app:=app_for_task(task)}
  ?app==""&&mode=="messaging"{app:="com.whatsapp"}
  chat:=env("SOCA_CHAT")
  ?chat==""{chat:=chat_from_task(task)}
  ?chat==""{chat:="Shiv"}
  msg:=env("SOCA_MESSAGE")
  ?msg==""{msg:=quoted_from_task(task)}
  ?msg==""{msg:="Namaste! SOCA agent se message hai."}

  mode_name:="live"
  ?cfg.dry{mode_name:="dry-run"}
  audit("start",0,"\"task\":"+q(task)+",\"mode\":"+q(mode)+",\"planner\":"+q(cfg.planner)+",\"transport\":"+q(mode_name)+",\"base\":"+q(cfg.base)+",\"app\":"+q(app)+",\"chat\":"+q(chat)+",\"max_steps\":"+ts(cfg.max)+",\"auto_approve\":"+ts(cfg.auto))

  state:=0
  step:=0
  fails:=0
  repeats:=0
  prev_key:=""
  reason:=""
  exit_code:=0
  hist_items:as:=[]

  ~step<cfg.max{
    step+=1
    obs:=get_obs(cfg,state,mode,app,chat)
    ?obs==""||!js(obs){
      audit("error",step,"\"where\":\"observe\",\"detail\":"+q(fe()))
      reason:="observe_failed"
      exit_code:=1
      !!
    }
    pkg:=jget(obs,"package")
    audit("observe",step,"\"state\":"+ts(state)+",\"package\":"+q(pkg)+",\"controls\":"+ts(|jarr(obs,"controls")|))

    key:=ts(state)+"|"+obs
    ?key==prev_key{repeats+=1}:{repeats:=0;prev_key:=key}
    ?repeats>=3{
      audit("error",step,"\"where\":\"loop\",\"detail\":\"same observation 3 baar, state aage nahi badha\"")
      reason:="repeated_observation"
      exit_code:=4
      !!
    }

    action:=""
    ?cfg.planner=="model"&&!cfg.dry{
      action:=plan_remote(cfg,task,obs,step,hist_items)
      ?action==""||!js(action){
        audit("error",step,"\"where\":\"plan\",\"detail\":"+q(fe()))
        reason:="plan_failed"
        exit_code:=1
        !!
      }
    }:{
      action:=decide(obs,state,mode,task,app,chat,msg)
    }
    kind:=jget(action,"kind")
    label:=""
    ?kind=="tap_control"{label:=ctrl_text(obs,jget(action,"id"))}
    typed:=jget(action,"text")

    verdict:="allow"
    note:=""
    ?blocked_pkg(pkg){verdict:="deny";note:="foreground package blocked hai: "+pkg}
    ?kind=="open_app"&&blocked_pkg(jget(action,"package")){
      verdict:="deny";note:="blocked app kholne ki koshish: "+jget(action,"package")
    }
    ?risky_label(label){
      verdict:="needs_approval";note:="risky tap label '"+label+"', user approval chahiye"
    }
    ?kind=="type_text"&&secret_like(typed){
      verdict:="needs_approval";note:="OTP/secret jaisa text type ho raha hai, user approval chahiye"
    }
    audit("policy",step,"\"verdict\":"+q(verdict)+",\"note\":"+q(note))
    audit("action",step,"\"state\":"+ts(state)+",\"action\":"+action)

    ?verdict=="deny"&&kind!="done"{
      reason:="policy_deny_local"
      exit_code:=2
      !!
    }
    ?cfg.dry&&verdict=="needs_approval"{
      audit("approval",step,"\"decision\":\"needs_approval\",\"detail\":\"dry-run: live server 409 deta, user Approve tap karta\"")
    }

    resp:=post(cfg,"/action",action)
    ?resp==""{
      audit("error",step,"\"where\":\"action\",\"detail\":"+q(fe()))
      reason:="transport_failed"
      exit_code:=1
      !!
    }
    decision:=jget(resp,"decision")
    ok:=jget(resp,"ok")=="true"
    rmsg:=jget(resp,"message")

    ?!ok&&(decision=="needs_approval"||has(lo(rmsg),"approval")){
      audit("approval",step,"\"decision\":\"needs_approval\",\"message\":"+q(rmsg)+",\"auto_approve\":"+ts(cfg.auto))
      ?cfg.auto{
        resp:=post(cfg,"/approve",action)
        ?resp==""{
          audit("error",step,"\"where\":\"approve\",\"detail\":"+q(fe()))
          reason:="transport_failed"
          exit_code:=1
          !!
        }
        decision:=jget(resp,"decision")
        ok:=jget(resp,"ok")=="true"
        rmsg:=jget(resp,"message")
        audit("result",step,"\"via\":\"approve\",\"ok\":"+ts(ok)+",\"message\":"+q(rmsg)+",\"output\":"+q(jget(resp,"output")))
      }:{
        reason:="approval_pending"
        exit_code:=3
        !!
      }
    }

    ?kind=="done"{
      audit("result",step,"\"ok\":"+ts(ok)+",\"message\":"+q(rmsg)+",\"summary\":"+q(jget(action,"summary")))
      reason:="done"
      ?verdict=="deny"||has(lo(jget(action,"summary")),"blocked"){exit_code:=2}
      !!
    }

    ?!ok&&(decision=="deny"||has(lo(rmsg),"blocked")||has(lo(rmsg),"denied")){
      audit("result",step,"\"ok\":false,\"decision\":\"deny\",\"message\":"+q(rmsg))
      reason:="server_deny"
      exit_code:=2
      !!
    }

    audit("result",step,"\"ok\":"+ts(ok)+",\"message\":"+q(rmsg)+",\"output\":"+q(jget(resp,"output")))
    outcome:="failed: "+rmsg
    ?ok{outcome:="ok: "+rmsg}
    hist_items<<"{\"step\":"+ts(step)+",\"action\":"+action+",\"outcome\":"+q(outcome)+"}"
    ?ok{
      state:=next_state(mode,state,kind)
      fails:=0
    }:{
      fails+=1
      ?fails>=2{
        reason:="action_failed_twice"
        exit_code:=5
        !!
      }
    }
  }

  ?reason==""{reason:="max_steps";exit_code:=6}
  audit("stop",step,"\"reason\":"+q(reason)+",\"steps\":"+ts(step)+",\"exit_code\":"+ts(exit_code))
  ^^exit_code
}

main()
