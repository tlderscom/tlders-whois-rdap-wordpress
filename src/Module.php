<?php
namespace TLDers\Whois;

use TLDers\Core\Features;
use TLDers\Core\Domain;
use TLDers\Core\Module as Base;
use WP_REST_Request;

defined( 'ABSPATH' ) || exit;

final class Module extends Base {

	public function slug(): string {
		return 'whois';
	}

	public function name(): string {
		return 'TLDers WHOIS & RDAP Lookup';
	}

	public function version(): string {
		return '0.2.0';
	}

	public function description(): string {
		return __( 'Domain registration lookup (RDAP with WHOIS fallback).', 'tlders-whois-rdap' );
	}

	public function shortcodes(): array {
		return array( 'tlders_whois' );
	}

	public function free_features(): array {
		return array(
			__( 'RDAP lookup with the IANA bootstrap, WHOIS port-43 fallback', 'tlders-whois-rdap' ),
			__( 'Registrar, dates, status, name servers, DNSSEC and abuse contact', 'tlders-whois-rdap' ),
			__( 'Caching and per-visitor rate limits', 'tlders-whois-rdap' ),
			__( 'Shortcode and block', 'tlders-whois-rdap' ),
		);
	}

	public function pro_features(): array {
		return array(
			'whois.bulk' => array( 'label' => __( 'Bulk lookup with CSV export', 'tlders-whois-rdap' ), 'description' => __( 'Look up to 100 domains at once in the admin and download the results as a spreadsheet.', 'tlders-whois-rdap' ) ),
			'whois.watch' => array( 'label' => __( 'Domain watch and history', 'tlders-whois-rdap' ), 'description' => __( 'Watch domains daily and get an email when their status, registrar, name servers or expiry change, with a history of every change.', 'tlders-whois-rdap' ) ),
			'whois.register' => array( 'label' => __( 'Register button', 'tlders-whois-rdap' ), 'description' => __( 'Show a Register button with your affiliate link when a domain is not registered.', 'tlders-whois-rdap' ) ),
		);
	}

	public function settings_fields(): array {
		return array(
			'cache_hours'    => array( 'type' => 'number', 'label' => __( 'Cache results (hours)', 'tlders-whois-rdap' ), 'default' => 6, 'min' => 0 ),
			'whois_fallback' => array( 'type' => 'checkbox', 'label' => __( 'WHOIS fallback', 'tlders-whois-rdap' ), 'default' => true, 'description' => __( 'Query port-43 WHOIS for TLDs without RDAP (needs outbound TCP 43).', 'tlders-whois-rdap' ) ),
			'show_raw'       => array( 'type' => 'checkbox', 'label' => __( 'Show raw WHOIS', 'tlders-whois-rdap' ), 'default' => false, 'description' => __( 'Show the raw WHOIS text to visitors.', 'tlders-whois-rdap' ) ),
			'rate_limit'     => array( 'type' => 'number', 'label' => __( 'Lookups per visitor per minute', 'tlders-whois-rdap' ), 'default' => 20, 'min' => 1 ),
		);
	}

	public function init(): void {
		add_shortcode( 'tlders_whois', array( $this, 'shortcode' ) );
	}

	public function register_routes(): void {
		$this->public_route(
			'/whois',
			array( $this, 'rest_lookup' ),
			array( 'domain' => array( 'required' => true, 'type' => 'string' ) )
		);
	}

	/**
	 * Look up one domain with this plugin's settings. $cache_ttl overrides the cache (0 = fresh).
	 *
	 * @return array|\WP_Error
	 */
	public function lookup_domain( string $domain, ?int $cache_ttl = null ) {
		$domain = Domain::normalize( $domain, true );
		if ( is_wp_error( $domain ) ) {
			return $domain;
		}
		$lookup = new Lookup( $cache_ttl ?? (int) $this->setting( 'cache_hours' ) * HOUR_IN_SECONDS, (bool) $this->setting( 'whois_fallback' ) );
		return $lookup->lookup( $domain );
	}

	public function rest_lookup( WP_REST_Request $request ) {
		$domain = Domain::normalize( (string) $request['domain'], true );
		if ( is_wp_error( $domain ) ) {
			return $domain;
		}
		$lookup = new Lookup( (int) $this->setting( 'cache_hours' ) * HOUR_IN_SECONDS, (bool) $this->setting( 'whois_fallback' ) );
		$result = $lookup->lookup( $domain );

		if ( ! is_wp_error( $result ) && ! $this->setting( 'show_raw' ) && ! current_user_can( 'manage_options' ) ) {
			unset( $result['raw'] );
		}
		return apply_filters( 'tlders_whois_result', $result, $domain );
	}

	public function shortcode( $atts ): string {
		$atts = shortcode_atts( array( 'placeholder' => 'example.com', 'button' => __( 'Lookup', 'tlders-whois-rdap' ) ), $atts, 'tlders_whois' );
		$this->enqueue_assets();

		$field = sprintf(
			'<label class="screen-reader-text" for="%1$s">%2$s</label><input type="text" id="%1$s" name="domain" placeholder="%3$s" required autocomplete="off" spellcheck="false">',
			esc_attr( wp_unique_id( 'tlders-whois-' ) ),
			esc_html__( 'Domain name', 'tlders-whois-rdap' ),
			esc_attr( $atts['placeholder'] )
		);
		return $this->tool_markup( 'tlders-whois', $field, $atts['button'] );
	}

	protected function render_settings_extra(): void {
		/** TLDers Pro adds its tools for this plugin here. */
		do_action( 'tlders_whois_settings_extra', $this );
		foreach ( array_keys( $this->pro_features() ) as $id ) {
			if ( ! Features::can_use( $id ) ) {
				echo Features::locked( $id ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in locked().
			}
		}
	}
}
