"""Offline built-UI test. Use a disposable Chromium profile and a mock Wails bridge."""
from pathlib import Path
import argparse
from playwright.sync_api import sync_playwright, expect
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1] / 'frontend' / 'dist'
mock = """
const router={ID:'router-1', Host:'192.168.10.1', Username:'root', Port:22,
 Fingerprint:'SHA256:'+'x'.repeat(43), Name:'Домашний роутер', Preset:'blocked-only',
 Remembered:true, Pilot:'', Upstream:'', Checked:'2026-01-01T10:00:00Z', Model:'RA72',Firmware:'1.0.122',LastStatus:'Обнаружена установка'}
const server={ID:'s',Name:'Проверочный сервер для дома',Protocol:'trojan',Host:'server.example',Port:443}
const health={service_running:true,dns_ok:true,tunnel_https_ok:true,direct_https_ok:true}
let configured=false
let releaseCheck=false
window.go={app:{App:{
Library: async()=>({Active:configured?router.ID:'',Selected:configured?server.ID:'',Routers:configured?[router]:[],Servers:configured?[server]:[]}),
DetectLocalClientIP:async()=>'192.168.10.2',
GetDomains:async()=>['new.example'],
LoadInstalledDomains:async()=>['medal.tv','api.medal.tv','cdn.medal.tv'],
DefaultDomainPreset:async()=>['preset.example'],
UpdateStatus:async()=>({current:'0.1.0-rc.1',auto:true,preview:false,version:'',trusted:false,progress:-1,message:'Проверка обновлений недоступна. Сеть отключена.'}),
InspectRouter:async()=>{configured=true;return {passport:{model:'RA72',os_type:'MiWiFi',is_root:true,permanent_installed:true},
compat:{supported:true,driver_name:'MiWiFi',summary:'Проверка завершена',checks:[{id:'memory',status:'warn',title:'Память',detail:'Ограничение памяти. '.repeat(22)}]}}},
Diagnose:async()=>({Health:health,Config:true,Rules:true,Autostart:true,Engine:'1.12.25',Mechanism:'tun_iptables'}),
}}}
"""
def intercept(route):
    parsed=urlparse(route.request.url)
    target=(ROOT / (parsed.path.lstrip('/') or 'index.html')).resolve()
    if parsed.hostname=='127.0.0.1' and target.is_relative_to(ROOT) and target.is_file():
        route.fulfill(path=target)
    else:
        route.abort()

def test(browser,scale,output):
    width=round(760/scale)
    context=browser.new_context(viewport={'width':width,'height':round(740/scale)},device_scale_factor=scale,locale='ru-RU')
    context.route("**/*",intercept)
    p=context.new_page()
    errors=[]
    p.on("pageerror",lambda e: errors.append(str(e)))
    p.add_init_script(mock)
    p.goto('http://127.0.0.1:8000/')
    p.set_default_timeout(5000)
    def button(name):return p.get_by_role('button',name=name,exact=True)
    expect(button('Серверы')).to_be_enabled()
    p.keyboard.press('Tab')
    expect(button('Серверы')).to_be_focused()
    if output and scale==1:p.screenshot(path=output/'first.png')
    p.get_by_label('Адрес роутера').fill('192.168.10.1')
    p.get_by_label('Пароль администратора роутера').fill('fixture')
    button('Настроить').click()
    expect(p.get_by_text('Домашний роутер',exact=True)).to_be_visible()
    if output and scale==1:p.screenshot(path=output/'home.png',full_page=True)
    button('Прочитать с роутера').click()
    button('Дополнить пресетом').click()
    expect(p.get_by_label('Домены на роутере')).to_have_value('medal.tv\napi.medal.tv\ncdn.medal.tv\npreset.example')
    p.get_by_text('Диагностика, маршруты и отчёт').click()
    button('Проверить службу, DNS и HTTPS').click()
    expect(p.get_by_text('Работает',exact=True).first).to_be_visible()
    button('Серверы').click()
    expect(p.locator('article.server')).to_have_count(1)
    if output and scale==1.5:p.screenshot(path=output/'small.png')
    for w in [width,420,340]:
        p.set_viewport_size({'width':w,'height':480})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth+1"), ("horizontal overflow",w)
    assert not errors,errors
    print(f"PASS Chromium {scale*100:g}% DPR and viewport widths {width}, 420, 340, keyboard focus, profile, domains, health")
    context.close()

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument('--screens',type=Path)
    ap.add_argument('--channel',default="msedge")
    opt=ap.parse_args()
    with sync_playwright() as pw:
        browser=pw.chromium.launch(channel=opt.channel,headless=True)
        for factor in [1,1.25,1.5]:test(browser,factor,opt.screens)
        browser.close()
