(function (T) {
	'use strict';
	var esc = T.esc;

	function date(iso) {
		if (!iso) return '';
		var d = new Date(iso);
		return isNaN(d) ? iso : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
	}

	function expiry(iso) {
		if (!iso) return '';
		var days = Math.round((new Date(iso) - Date.now()) / 864e5);
		if (isNaN(days)) return esc(iso);
		var tone = days < 0 ? 'bad' : days < 30 ? 'warn' : 'ok';
		var label = days < 0 ? 'expired' : days + ' days left';
		return esc(date(iso)) + ' ' + T.badge(label, tone);
	}

	T.initAll('.tlders-whois', 'whois', function (r) {
		var name = r.unicode && r.unicode !== r.domain ? r.unicode + ' (' + r.domain + ')' : r.domain;
		if (!r.registered) {
			var reg0 = r.register_url ? ' <a class="tlders-btn" href="' + esc(r.register_url) + '" target="_blank" rel="sponsored nofollow noopener">' + esc(r.register_text || 'Register') + '</a>' : '';
			return '<p class="tlders-summary">' + esc(name) + ' ' + T.badge('Not registered — may be available', 'ok') + reg0 + '</p>';
		}
		var reg = r.registrar || {};
		var html = '<p class="tlders-summary">' + esc(name) + ' ' + T.badge('Registered', 'neutral') + '</p>';
		html += T.table([
			['Registrar', reg.name],
			['IANA ID', reg.iana_id],
			['Registered', date(r.events.registered)],
			['Last updated', date(r.events.updated)],
			['Status', r.status],
			['Name servers', r.nameservers],
			['DNSSEC', r.dnssec ? 'Signed' : 'Unsigned'],
			['Abuse contact', [reg.abuse_email, reg.abuse_phone].filter(Boolean)],
			['Source', r.source === 'rdap' ? 'RDAP' : 'WHOIS (' + r.server + ')']
		]);
		// Expiry gets a coloured badge, so insert it as HTML after the table is built.
		if (r.events.expires) {
			html = html.replace('</tbody>', '<tr><th scope="row">Expires</th><td>' + expiry(r.events.expires) + '</td></tr></tbody>');
		}
		if (r.raw) html += '<details><summary>Raw WHOIS</summary><pre class="tlders-raw">' + esc(r.raw) + '</pre></details>';
		return html;
	});
})(window.TLDers);
