<?php
/**
 * Plugin Name:       TLDers WHOIS & RDAP Lookup
 * Plugin URI:        https://tlders.com/
 * Description:       Domain registration lookup via RDAP (IANA bootstrap) with WHOIS port-43 fallback. Shortcode: [tlders_whois]
 * Version:           0.1.0
 * Requires at least: 6.5
 * Requires PHP:      8.0
 * Requires Plugins:  tlders-core
 * Author:            TLDers
 * License:           GPL-2.0-or-later
 * Text Domain:       tlders-whois-rdap
 */

defined( 'ABSPATH' ) || exit;

add_action(
	'tlders_core_loaded',
	static function (): void {
		require_once __DIR__ . '/src/Lookup.php';
		require_once __DIR__ . '/src/Module.php';
		( new TLDers\Whois\Module( __FILE__ ) )->boot();
	}
);

add_action(
	'admin_notices',
	static function (): void {
		if ( ! did_action( 'tlders_core_loaded' ) && current_user_can( 'activate_plugins' ) ) {
			echo '<div class="notice notice-error"><p>' . esc_html__( 'TLDers WHOIS & RDAP Lookup requires the TLDers Core plugin.', 'tlders-whois-rdap' ) . '</p></div>';
		}
	}
);
