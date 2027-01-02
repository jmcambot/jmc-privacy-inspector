"""Status rules, using invented reports and hosts entries only."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_native import render, SAMPLE, ROOT

HOST='s-cdn.anthropic.com'
HOSTS=r'''
require "./JMC-Privacy-Inspector.command";
local $main::R={findings=>{},warnings=>{},coverage=>{ps=>1},partial=>0};
local $main::root=$ARGV[0];
classify_hosts();
my ($v)=verdict($main::R,0);
print JSON::PP->new->encode([$v,$main::R->{coverage}]);
'''


class Verdict(unittest.TestCase):
    def report(self,*codes,partial=0,**coverage):
        c=dict(hosts=1,ps=1)
        c.update(coverage)
        return render(dict(SAMPLE,coverage=c,partial=partial,warnings={},preferences={},
                           findings={code:{"macOS":1} for code in codes}))

    def status(self,r,color):
        for lang,title in zip(("fr","en"),{"unknown":("⚪ NON CONCLUANT","⚪ INCONCLUSIVE"),"green":("🟢 TOUT VA BIEN","🟢 ALL CLEAR"),
                                            "orange":("🟠 À VÉRIFIER","🟠 REVIEW NEEDED"),
                                            "red":("🔴 PROBLÈME","🔴 PROBLEM")}[color]):
            section=r[lang].split("\n\n")[1]
            self.assertEqual(section.splitlines()[0],title)
            self.assertIn(HOST,section)
            self.assertEqual(sum(r[lang].count(c) for c in "🟠🟢🔴⚪"),1)

    def hosts(self,*ips):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d).resolve()
            hosts=base/'private/etc/hosts'
            hosts.parent.mkdir(parents=True)
            data="".join(f"{ip} {HOST}\n" for ip in ips)
            hosts.write_text(data)
            p=subprocess.run(["/usr/bin/perl","-T","-e",HOSTS,base],cwd=ROOT,
                             timeout=5,capture_output=True,check=True)
            self.assertFalse(p.stderr)
            self.assertEqual(hosts.read_text(),data)
            return json.loads(p.stdout)

    def test_no_block_rule_is_neutral(self):
        r=self.report()
        self.status(r,"green")
        self.assertIn("Aucune règle dans hosts",r["fr"])

    def test_dual_local(self):
        r=self.report("HOSTS_V4","HOSTS_V6")
        self.status(r,"green")
        self.assertIn("IPv4 + IPv6",r["fr"])
        self.assertEqual(self.hosts("0.0.0.0","::")[0],"green")

    def test_partial_with_useful_data(self):
        for r in [self.report(partial=1,databases=3),self.report(skills_requested=1,agent_1=1),self.report(ps=0,log=1)]:
            self.assertIn("🟢 AUCUN PROBLÈME DÉTECTÉ",r["fr"])
            self.assertIn("🟢 NO ISSUES DETECTED",r["en"])
            self.assertIn("Contrôle partiel",r["fr"].split("\n\n")[1])
            self.assertIn("Partial scan",r["en"].split("\n\n")[1])
            self.assertEqual((r["partial"],r["snapshot"]["partial"]),(1,1))

    def test_partial_keeps_findings(self):
        for code in ("AG_EDIT","HOSTS_V4","WEB_KEY","SK_SECRET"):
            self.status(self.report(code,partial=1,databases=1),"orange")

    def test_partial_without_evidence(self):
        self.status(self.report(partial=1),"unknown")
        self.status(self.report(hosts=0),"unknown")
        self.status(self.report(ps=0),"unknown")

    def test_missing_optional_data(self):
        for key in ["agents_requested","skills_requested","resources_requested","log_db_requested"]:
            self.status(self.report(**{key:1}),"unknown")

    def test_partial_explains_empty_optional_checks(self):
        for flag,label in (("skills_requested","SKILL.md"),("agents_requested","Agent settings"),
                           ("resources_requested","Application resources"),("log_db_requested","Codex log database")):
            r=self.report(databases=1,**{flag:1})
            self.assertIn(label+" — no usable data",r["en"].split("12   SCOPE AND LIMITATIONS")[1])
            self.assertIn("aucune donnée exploitable",r["fr"].split("12   PORTÉE ET LIMITES")[1])
            self.assertEqual(r["partial"],1)

    def test_ordinary_installation_is_neutral(self):
        self.status(self.report("APP","DATA","SITE"),"green")

    def test_old_traces_even_with_redirections(self):
        for marker in ["WEB_KEY","WEB_RESPONSE","UF_INIT","UF_WORKER","SIFT_IMAGE","TITLE_2XX"]:
            self.status(self.report(marker,"HOSTS_V4","HOSTS_V6"),"orange")

    def test_skills_and_permissions_need_context(self):
        for marker in ["SK_PIPE","SK_SECRET","SK_INVISIBLE","SK_OVERRIDE","AG_FULL","AG_BYPASS","AG_WIDE","MCP_HTTP"]:
            self.status(self.report(marker),"orange")

    def test_conflict_requires_same_family(self):
        for ips in [("0.0.0.0","2001:db8::1"),("::1","192.0.2.1"),("::1",),("0.0.0.0",),("192.0.2.1",)]:
            self.assertEqual(self.hosts(*ips)[0],"orange")

    def test_v4_conflict(self):
        v,c=self.hosts("192.0.2.1","0.0.0.0")
        self.assertEqual(v,"red")
        self.assertEqual(c["hosts_conflict_v4"],1)

    def test_v6_conflict(self):
        v,c=self.hosts("::","2001:db8::7")
        self.assertEqual(v,"red")
        self.assertEqual(c["hosts_conflict_v6"],1)

    def test_confirmed_conflict_precedes_partial(self):
        r=self.report("HOSTS_V4","HOSTS_OTHER","SK_OVERRIDE",partial=1,hosts_conflict_v4=1)
        self.status(r,"red")
        self.assertIn("Contrôle partiel",r["fr"].split("\n\n")[1])

    def test_clean_skill_has_only_file_scope(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d).resolve()/"SKILL.md"
            f.write_text("Summarize a fictional paragraph.")
            p=subprocess.run(["/usr/bin/perl","-T","JMC-Privacy-Inspector.command","--app-skill",f],
                             cwd=ROOT,timeout=5,capture_output=True,check=True)
            report=json.loads(p.stdout)
            self.assertIn("🟢 TOUT VA BIEN",report["fr"])
            self.assertNotIn(HOST,report["fr"])
            self.assertIn("this file",report["en"])
