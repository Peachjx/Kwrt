local m, s, o

m = Map("campus_auth", translate("HTTPS 反检测 (ua3f MITM)"),
	translate("让 ua3f 也透明接管 443 (HTTPS MitM)，把所有内网设备的 TLS ClientHello(JA3) 收敛成同一个指纹，从根上消除校园网『多设备共享』检测——这正是此前触发 www.sharecnt.asia 的原因。开启后，路由器下每台设备都必须安装本页提供的 CA 证书，否则 HTTPS 会报证书错误/无法访问。"))

function m:on_commit()
	local uci = require "luci.model.uci".cursor()
	local en = uci:get("campus_auth", "mitm", "enabled") or "0"
	local portal = uci:get("campus_auth", "mitm", "cert_portal") or "0"
	if en == "1" then
		os.execute("/usr/libexec/campus-auth/mitm_setup.sh enable >/dev/null 2>&1")
	else
		os.execute("/usr/libexec/campus-auth/mitm_setup.sh disable >/dev/null 2>&1")
	end
	if portal == "1" and en == "1" then
		os.execute("/usr/libexec/campus-auth/cert_portal.sh enable >/dev/null 2>&1")
	else
		os.execute("/usr/libexec/campus-auth/cert_portal.sh disable >/dev/null 2>&1")
	end
end

s = m:section(TypedSection, "mitm", "")
s.addremove = false
s.anonymous = true

o = s:option(Flag, "enabled", translate("启用 ua3f 接管 443 (HTTPS MITM)"))
o.rmempty = false
o.description = translate("开启后：①端口 443 透明重定向到 ua3f；②屏蔽 QUIC(UDP/443) 强制走 TCP 以便被拦截；③ua3f 以 MitM 模式用本页 CA 重新签发站点证书。务必先在下方下载并安装 CA 证书到每台设备。")

o = s:option(Value, "hostname", translate("MitM 主机名 (留空=全部)"))
o.placeholder = "*"
o.rmempty = true
o:depends("enabled", "1")
o.description = translate("仅对这些主机做 MitM，支持通配符 * 与 :port，例如 *.example.com,api.x.com:8443。默认 * 表示对所有 443 流量做 MitM。")

o = s:option(Flag, "skip_verify", translate("跳过上游证书校验 (mitm-insecure-skip-verify)"))
o.rmempty = false
o:depends("enabled", "1")
o.description = translate("不校验目标站点真实证书。仅在你确信网络环境安全、且个别站点自签导致 MITM 失败时再开启。")

o = s:option(Flag, "cert_portal", translate("未装证书设备自动弹出 CA 下载页"))
o.rmempty = false
o:depends("enabled", "1")
o.description = translate("开启后：路由器下尚未安装 CA 证书的设备，其 HTTP 流量会被透明劫持到一个本地证书下载页（可一键下载 PEM/.p12 并查看各系统安装方法）；已安装并信任证书的设备自动放行、不受影响。装好证书后页面会自动检测并解除劫持。需先确保上方『启用 ua3f 接管 443』已开启。")

-- Certificate status display
local cert_status = s:option(DummyValue, "_cert_status", translate("CA 证书状态"))
cert_status.rawhtml = true
function cert_status.cfgvalue(self, section)
	local uci = require "luci.model.uci".cursor()
	local p12 = uci:get("ua3f", "main", "mitm_ca_p12_base64")
	if p12 and p12 ~= "" then
		return '<input disabled type="button" style="opacity:1" class="btn cbi-button cbi-button-add" value="' ..
			translate("CA 证书已固定（持久保存 + 备份，默认不会失效）") .. '" />' ..
			'<p style="color:#666;margin-top:6px">' ..
			translate("该证书有效期 10 年并已持久化；除非点击下方『删除证书』，否则不会被重置或自动失效。") .. '</p>'
	else
		return '<input disabled type="button" style="opacity:1" class="btn cbi-button cbi-button-reset" value="' ..
			translate("尚未生成 CA 证书，请点下方『重新生成 CA』") .. '" />'
	end
end

-- Download / management buttons + per-OS install instructions
local btns = s:option(DummyValue, "_mitm_btns", translate("证书下载 / 管理"))
btns.rawhtml = true
function btns.cfgvalue(self, section) return "" end
function btns.render(self, section, scope)
	local d = luci.dispatcher
	local u_gen = d.build_url("admin","services","ua3f","mitm_generate_cert")
	local u_pem = d.build_url("admin","services","ua3f","mitm_export_cert")
	local u_p12 = d.build_url("admin","services","campus_auth","mitm_export_cert_p12")
	local u_del = d.build_url("admin","services","campus_auth","mitm_delete_cert")
	local T = {
		confirm = translate("重新生成 CA？旧证书将失效，所有已安装设备需重新安装新证书。"),
		pass    = translate("可选：为 CA 设置导出口令（留空=无）："),
		gening  = translate("生成中..."),
		genbtn  = translate("重新生成 CA"),
		ok      = translate("CA 已生成，请下载并安装到各设备。"),
		fail    = translate("生成失败"),
		neterr  = translate("网络错误"),
		delconf = translate("确定删除 CA 证书吗？删除将同时关闭 MITM（443 接管），且已安装该证书的设备将恢复为未信任状态、HTTPS 需重新处理。此操作不可自动撤销。"),
		delbtn  = translate("删除证书"),
		deling  = translate("删除中..."),
		delok   = translate("CA 证书已删除，MITM 已关闭。"),
	}
	local html = string.format([[
	<div class="cbi-value">
		<label class="cbi-value-title">%s</label>
		<div class="cbi-value-field" style="display:flex;gap:10px;flex-wrap:wrap;">
			<input type="button" class="btn cbi-button cbi-button-link" value="%s" id="camitm-gen"/>
			<input type="button" class="btn cbi-button cbi-button-apply" value="%s" id="camitm-pem"/>
			<input type="button" class="btn cbi-button cbi-button-apply" value="%s" id="camitm-p12"/>
			<input type="button" class="btn cbi-button cbi-button-remove" value="%s" id="camitm-del"/>
		</div>
	</div>
	<div class="cbi-value">
		<label class="cbi-value-title">%s</label>
		<div class="cbi-value-field">
		<ul style="margin:0;padding-left:18px;line-height:1.7">
			<li><b>Windows</b>：双击 <code>ua3f-ca.pem</code>（或改后缀 .crt）→ 安装证书 → 存储位置选「受信任的根证书颁发机构」→ 下一步完成，然后重启浏览器。</li>
			<li><b>macOS</b>：双击 <code>ua3f-ca.p12</code> → 钥匙串访问 → 选中证书 → 右键「显示简介」→ 信任 → 使用此证书时：始终信任。</li>
			<li><b>iOS / iPadOS</b>：用 Safari 打开本页点「下载 CA (.p12)」→ 设置 → 已下载描述文件 → 安装 → 设置 → 通用 → 关于本机 → 证书信任设置 → 对 ua3f CA 启用「完全信任」。</li>
			<li><b>Android</b>：设置 → 安全 → 更多安全设置 / 加密与凭据 → 从存储设备安装 → 选 <code>ua3f-ca.pem</code> → 用途选「VPN 和应用」。</li>
			<li><b>鸿蒙 HarmonyOS</b>：设置 → 安全 → 更多安全设置 → 加密和凭据 → 从存储设备安装 → 选证书 → 安装，并在「信任的凭据」中确认启用。</li>
			<li><b>Linux</b>：将 <code>ua3f-ca.pem</code> 复制到 <code>/usr/local/share/ca-certificates/ua3f.crt</code> 后执行 <code>update-ca-certificates</code>；或在浏览器设置中手动导入。</li>
		</ul>
		<p style="color:#b00">⚠️ 未安装 CA 的设备，开启本功能后所有 HTTPS 网站都会证书报错 / 无法访问。每台设备都需单独安装。删除证书只能在本页通过『删除证书』按钮进行。</p>
		</div>
		</div>
	<script>
	(function(){
		var tokenInput = document.querySelector('input[name="token"]');
		var token = tokenInput ? tokenInput.value : '';
		var genBtn = document.getElementById('camitm-gen');
		genBtn.addEventListener('click', function(e){
			e.preventDefault();
			if(!confirm('%s')) return;
			var pass = prompt('%s','');
			if(pass===null) return;
			genBtn.disabled = true; genBtn.value = '%s';
			var x = new XMLHttpRequest();
			x.open('POST','%s', true);
			x.setRequestHeader('Content-Type','application/x-www-form-urlencoded');
			x.onload = function(){
				genBtn.disabled = false; genBtn.value = '%s';
				try{ var r = JSON.parse(x.responseText);
					if(r.success){ alert('%s'); location.reload(); }
					else { alert('%s' + (r.error||'')); }
				}catch(e2){ alert('%s'); }
			};
			x.onerror = function(){ genBtn.disabled=false; genBtn.value='%s'; alert('%s'); };
			x.send('token='+encodeURIComponent(token)+'&passphrase='+encodeURIComponent(pass));
		});
		document.getElementById('camitm-pem').addEventListener('click', function(e){
			e.preventDefault();
			window.location.href = '%s' + '?token=' + encodeURIComponent(token);
		});
		document.getElementById('camitm-p12').addEventListener('click', function(e){
			e.preventDefault();
			window.location.href = '%s' + '?token=' + encodeURIComponent(token);
		});
		var delBtn = document.getElementById('camitm-del');
		delBtn.addEventListener('click', function(e){
			e.preventDefault();
			if(!confirm('%s')) return;
			delBtn.disabled = true; delBtn.value = '%s';
			var y = new XMLHttpRequest();
			y.open('POST','%s', true);
			y.setRequestHeader('Content-Type','application/x-www-form-urlencoded');
			y.onload = function(){
				try{ var r = JSON.parse(y.responseText);
					if(r.success){ alert('%s'); location.reload(); }
					else { delBtn.disabled=false; delBtn.value='%s'; alert('%s' + (r.error||'')); }
				}catch(e2){ delBtn.disabled=false; delBtn.value='%s'; alert('%s'); }
			};
			y.onerror = function(){ delBtn.disabled=false; delBtn.value='%s'; alert('%s'); };
			y.send('token='+encodeURIComponent(token));
		});
	})();
	</script>
	]], translate("证书下载 / 管理"), translate("重新生成 CA"), translate("下载 CA (PEM)"),
	    translate("下载 CA (PKCS#12 / .p12)"), translate("删除证书"), translate("各系统安装说明"),
	    T.confirm, T.pass, T.gening, u_gen, T.genbtn, T.ok, T.fail, T.neterr, T.genbtn, T.neterr, u_pem, u_p12,
	    T.delconf, T.deling, u_del, T.delok, T.delbtn, T.fail, T.neterr, T.delbtn, T.neterr, T.neterr)
	luci.http.write(html)
end

return m
