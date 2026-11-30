<?php
namespace TLDers\Whois;

use TLDers\Core\Domain;
use TLDers\Core\Http;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * RDAP-first domain lookup with a WHOIS (port 43) fallback for TLDs without RDAP.
 */
final class Lookup {

	private const BOOTSTRAP = 'https://data.iana.org/rdap/dns.json';

	public function __construct( private int $cache_ttl, private bool $whois_fallback ) {}

	/**
	 * @return array|WP_Error Normalised result: domain, source, registered, status[], events{}, registrar{}, nameservers[], dnssec, raw?
	 */
	public function lookup( string $domain ) {
		$server = $this->rdap_server( Domain::tld( $domain ) );

		if ( $server ) {
			// Subdomains are not in RDAP: walk up until we hit the registered name (approximates the PSL).
			$candidate = $domain;
			while ( true ) {
				$data = Http::get_json( $server . 'domain/' . rawurlencode( $candidate ), $this->cache_ttl, array( 'Accept' => 'application/rdap+json' ) );

				if ( ! is_wp_error( $data ) ) {
					return $this->parse_rdap( $data, $candidate );
				}
				if ( 'tlders_http_404' !== $data->get_error_code() ) {
					break; // Real error: try WHOIS below.
				}
				if ( substr_count( $candidate, '.' ) <= 1 ) {
					// Report what the user asked about, not the last parent we tried (e.g. "co.uk").
					return array(
						'domain'     => $domain,
						'unicode'    => Domain::to_unicode( $domain ),
						'source'     => 'rdap',
						'registered' => false,
					);
				}
				$candidate = substr( $candidate, strpos( $candidate, '.' ) + 1 );
			}
		}

		if ( $this->whois_fallback ) {
			return $this->whois( $domain );
		}
		return new WP_Error( 'tlders_no_rdap', __( 'This TLD does not offer RDAP and WHOIS fallback is disabled.', 'tlders-whois-rdap' ), array( 'status' => 422 ) );
	}

	private function rdap_server( string $tld ): ?string {
		$bootstrap = Http::get_json( self::BOOTSTRAP, DAY_IN_SECONDS );
		if ( is_wp_error( $bootstrap ) ) {
			return null;
		}
		foreach ( $bootstrap['services'] ?? array() as $service ) {
			if ( in_array( $tld, (array) $service[0], true ) && ! empty( $service[1][0] ) ) {
				return trailingslashit( $service[1][0] );
			}
		}
		return null;
	}

	private function parse_rdap( array $data, string $domain ): array {
		$events = array();
		foreach ( $data['events'] ?? array() as $event ) {
			if ( ! empty( $event['eventAction'] ) && ! empty( $event['eventDate'] ) ) {
				$events[ $event['eventAction'] ] = $event['eventDate'];
			}
		}

		$registrar = array();
		foreach ( $data['entities'] ?? array() as $entity ) {
			if ( in_array( 'registrar', (array) ( $entity['roles'] ?? array() ), true ) ) {
				$registrar['name'] = $this->vcard_value( $entity, 'fn' ) ?: ( $entity['handle'] ?? '' );
				foreach ( $entity['publicIds'] ?? array() as $pid ) {
					if ( 'IANA Registrar ID' === ( $pid['type'] ?? '' ) ) {
						$registrar['iana_id'] = $pid['identifier'];
					}
				}
				foreach ( $entity['links'] ?? array() as $link ) {
					if ( 'about' === ( $link['rel'] ?? '' ) && ! empty( $link['href'] ) ) {
						$registrar['url'] = $link['href'];
					}
				}
				foreach ( $entity['entities'] ?? array() as $sub ) {
					if ( in_array( 'abuse', (array) ( $sub['roles'] ?? array() ), true ) ) {
						$registrar['abuse_email'] = $this->vcard_value( $sub, 'email' );
						$registrar['abuse_phone'] = $this->vcard_value( $sub, 'tel' );
					}
				}
			}
		}

		$nameservers = array();
		foreach ( $data['nameservers'] ?? array() as $ns ) {
			if ( ! empty( $ns['ldhName'] ) ) {
				$nameservers[] = strtolower( $ns['ldhName'] );
			}
		}

		return array(
			'domain'      => strtolower( $data['ldhName'] ?? $domain ),
			'unicode'     => Domain::to_unicode( strtolower( $data['ldhName'] ?? $domain ) ),
			'source'      => 'rdap',
			'registered'  => true,
			'status'      => array_values( (array) ( $data['status'] ?? array() ) ),
			'events'      => array(
				'registered'  => $events['registration'] ?? null,
				'expires'     => $events['expiration'] ?? null,
				'updated'     => $events['last changed'] ?? null,
			),
			'registrar'   => $registrar,
			'nameservers' => $nameservers,
			'dnssec'      => ! empty( $data['secureDNS']['delegationSigned'] ),
		);
	}

	private function vcard_value( array $entity, string $prop ): string {
		foreach ( $entity['vcardArray'][1] ?? array() as $item ) {
			if ( ( $item[0] ?? '' ) === $prop ) {
				return is_string( $item[3] ?? null ) ? $item[3] : '';
			}
		}
		return '';
	}

	/* ------------------------------------------------------------------ WHOIS */

	/** @return array|WP_Error */
	private function whois( string $domain ) {
		$cache_key = 'tlders_whois_' . md5( $domain );
		$cached    = get_transient( $cache_key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$tld    = Domain::tld( $domain );
		$server = get_transient( 'tlders_whois_srv_' . $tld );
		if ( false === $server ) {
			$iana   = $this->query( 'whois.iana.org', $tld );
			$server = ( ! is_wp_error( $iana ) && preg_match( '/^(?:refer|whois):\s*(\S+)/mi', $iana, $m ) ) ? strtolower( $m[1] ) : '';
			set_transient( 'tlders_whois_srv_' . $tld, $server, WEEK_IN_SECONDS );
		}
		if ( ! $server || ! Domain::is_valid( $server ) ) {
			return new WP_Error( 'tlders_no_whois', __( 'No WHOIS server is known for this TLD.', 'tlders-whois-rdap' ), array( 'status' => 422 ) );
		}

		$raw = $this->query( $server, $domain );
		if ( is_wp_error( $raw ) ) {
			return $raw;
		}

		$field = static function ( array $patterns ) use ( $raw ): ?string {
			foreach ( $patterns as $p ) {
				if ( preg_match( '/^\s*' . $p . '\s*:\s*(.+)$/mi', $raw, $m ) ) {
					return trim( $m[1] );
				}
			}
			return null;
		};

		preg_match_all( '/^\s*(?:Name Server|nserver|Nameservers?)\s*:\s*(\S+)/mi', $raw, $ns );
		$not_found = (bool) preg_match( '/(no match|not found|no data found|no entries found|status:\s*free|is available)/i', $raw );

		$result = array(
			'domain'      => $domain,
			'unicode'     => Domain::to_unicode( $domain ),
			'source'      => 'whois',
			'server'      => $server,
			'registered'  => ! $not_found,
			'status'      => array(),
			'events'      => array(
				'registered' => $field( array( 'Creation Date', 'created', 'Registered on', 'Registration Time' ) ),
				'expires'    => $field( array( 'Registry Expiry Date', 'Expiration Date', 'Expiry date', 'expires', 'paid-till' ) ),
				'updated'    => $field( array( 'Updated Date', 'changed', 'Last updated', 'last-update' ) ),
			),
			'registrar'   => array_filter( array( 'name' => $field( array( 'Registrar', 'registrar', 'Sponsoring Registrar' ) ) ) ),
			'nameservers' => array_values( array_unique( array_map( 'strtolower', $ns[1] ) ) ),
			'dnssec'      => (bool) preg_match( '/^\s*DNSSEC\s*:\s*(signed|yes)/mi', $raw ),
			'raw'         => mb_substr( $raw, 0, 20000 ),
		);

		set_transient( $cache_key, $result, $this->cache_ttl );
		return $result;
	}

	/** @return string|WP_Error */
	private function query( string $server, string $q ) {
		// WHOIS is a plain TCP protocol on port 43: neither the HTTP API nor WP_Filesystem can speak it.
		$fp = @fsockopen( $server, 43, $errno, $errstr, 8 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_fsockopen
		if ( ! $fp ) {
			return new WP_Error( 'tlders_whois_connect', __( 'Could not reach the WHOIS server.', 'tlders-whois-rdap' ), array( 'status' => 502 ) );
		}
		stream_set_timeout( $fp, 8 );
		fwrite( $fp, $q . "\r\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$out = '';
		while ( ! feof( $fp ) && strlen( $out ) < 65536 ) {
			$chunk = fread( $fp, 8192 ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false === $chunk || ( '' === $chunk && stream_get_meta_data( $fp )['timed_out'] ) ) {
				break;
			}
			$out .= $chunk;
		}
		fclose( $fp ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		return mb_convert_encoding( $out, 'UTF-8', 'UTF-8, ISO-8859-1' );
	}
}
