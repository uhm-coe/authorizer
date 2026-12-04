<?php
/**
 * Authorizer
 *
 * @license  GPL-2.0+
 * @link     https://github.com/uhm-coe/authorizer
 * @package  authorizer
 */

namespace Authorizer;

use Authorizer\Helper;
use Authorizer\Options;
use Authorizer\Authorization;

// Prevent direct access.
defined( 'ABSPATH' ) || exit;

/**
 * Implements the authentication (is user who they say they are?) features of
 * the plugin.
 */
class Authentication extends Singleton {

	/**
	 * Tracks the external service used by the user currently logging out.
	 *
	 * @var string
	 */
	private static $authenticated_by = '';

	/**
	 * Authenticate against an external service.
	 *
	 * Filter: authenticate
	 *
	 * @param WP_User $user     user to authenticate.
	 * @param string  $username optional username to authenticate.
	 * @param string  $password optional password to authenticate.
	 * @return WP_User|WP_Error WP_User on success, WP_Error on failure.
	 */
	public function custom_authenticate( $user, $username, $password ) {
		// Pass through if already authenticated.
		if ( is_a( $user, 'WP_User' ) ) {
			return $user;
		} else {
			$user = null;
		}

		// If username and password are blank, this isn't a log in attempt.
		$is_login_attempt = strlen( $username ) > 0 && strlen( $password ) > 0;

		// Check to make sure that $username is not locked out due to too
		// many invalid login attempts. If it is, tell the user how much
		// time remains until they can try again.
		$unauthenticated_user            = $is_login_attempt ? get_user_by( 'login', $username ) : false;
		$unauthenticated_user_is_blocked = false;
		if ( $is_login_attempt && false !== $unauthenticated_user ) {
			$last_attempt = get_user_meta( $unauthenticated_user->ID, 'auth_settings_advanced_lockouts_time_last_failed', true );
			$num_attempts = get_user_meta( $unauthenticated_user->ID, 'auth_settings_advanced_lockouts_failed_attempts', true );
			// Also check the auth_blocked user_meta flag (users in blocked list will get this flag).
			$unauthenticated_user_is_blocked = get_user_meta( $unauthenticated_user->ID, 'auth_blocked', true ) === 'yes';
		} else {
			$last_attempt = get_option( 'auth_settings_advanced_lockouts_time_last_failed' );
			$num_attempts = get_option( 'auth_settings_advanced_lockouts_failed_attempts' );
		}

		// Inactive users should be treated like deleted users (we just
		// do this to preserve any content they created, but here we should
		// pretend they don't exist).
		if ( $unauthenticated_user_is_blocked ) {
			remove_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
			remove_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );
			return new \WP_Error( 'empty_password', __( '<strong>ERROR</strong>: Incorrect username or password.', 'authorizer' ) );
		}

		// Grab plugin settings.
		$options       = Options::get_instance();
		$auth_settings = $options->get_all( Helper::SINGLE_CONTEXT, 'allow override' );

		// Make sure $last_attempt (time) and $num_attempts are positive integers.
		// Note: this addresses resetting them if either is unset from above.
		$last_attempt = absint( $last_attempt );
		$num_attempts = absint( $num_attempts );

		// Create semantic lockout variables.
		$lockouts                        = $auth_settings['advanced_lockouts'];
		$time_since_last_fail            = time() - $last_attempt;
		$reset_duration                  = absint( $lockouts['reset_duration'] ) * 60; // minutes to seconds.
		$num_attempts_long_lockout       = absint( $lockouts['attempts_1'] ) + absint( $lockouts['attempts_2'] );
		$num_attempts_short_lockout      = absint( $lockouts['attempts_1'] );
		$seconds_remaining_long_lockout  = absint( $lockouts['duration_2'] ) * 60 - $time_since_last_fail;
		$seconds_remaining_short_lockout = absint( $lockouts['duration_1'] ) * 60 - $time_since_last_fail;

		// Check if we need to institute a lockout delay.
		if ( $is_login_attempt && $time_since_last_fail > $reset_duration ) {
			// Enough time has passed since the last invalid attempt and
			// now that we can reset the failed attempt count, and let this
			// login attempt go through.
			$num_attempts = 0; // This does nothing, but include it for semantic meaning.
		} elseif ( $is_login_attempt && $num_attempts > $num_attempts_long_lockout && $seconds_remaining_long_lockout > 0 ) {
			// Stronger lockout (1st/2nd round of invalid attempts reached)
			// Note: set the error code to 'empty_password' so it doesn't
			// trigger the wp_login_failed hook, which would continue to
			// increment the failed attempt count.
			remove_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
			remove_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );
			return new \WP_Error(
				'empty_password',
				sprintf(
					/* translators: 1: username 2: duration of lockout in seconds 3: duration of lockout as a phrase 4: lost password URL */
					__( '<strong>ERROR</strong>: There have been too many invalid login attempts for the username <strong>%1$s</strong>. Please wait <strong id="seconds_remaining" data-seconds="%2$s">%3$s</strong> before trying again. <a href="%4$s" title="Password Lost and Found">Lost your password</a>?', 'authorizer' ),
					$username,
					$seconds_remaining_long_lockout,
					Helper::seconds_as_sentence( $seconds_remaining_long_lockout ),
					wp_lostpassword_url()
				)
			);
		} elseif ( $is_login_attempt && $num_attempts > $num_attempts_short_lockout && $seconds_remaining_short_lockout > 0 ) {
			// Normal lockout (1st round of invalid attempts reached)
			// Note: set the error code to 'empty_password' so it doesn't
			// trigger the wp_login_failed hook, which would continue to
			// increment the failed attempt count.
			remove_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
			remove_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );
			return new \WP_Error(
				'empty_password',
				sprintf(
					/* translators: 1: username 2: duration of lockout in seconds 3: duration of lockout as a phrase 4: lost password URL */
					__( '<strong>ERROR</strong>: There have been too many invalid login attempts for the username <strong>%1$s</strong>. Please wait <strong id="seconds_remaining" data-seconds="%2$s">%3$s</strong> before trying again. <a href="%4$s" title="Password Lost and Found">Lost your password</a>?', 'authorizer' ),
					$username,
					$seconds_remaining_short_lockout,
					Helper::seconds_as_sentence( $seconds_remaining_short_lockout ),
					wp_lostpassword_url()
				)
			);
		}

		// Start external authentication.
		$externally_authenticated_emails = array();
		$authenticated_by                = '';
		$result                          = null;

		// Try OAuth2 authentication if it's enabled and we don't have a
		// successful login yet.
		if (
			isset( $auth_settings['oauth2'] ) &&
			'1' === $auth_settings['oauth2'] &&
			0 === count( $externally_authenticated_emails ) &&
			! is_wp_error( $result )
		) {
			$result = $this->custom_authenticate_oauth2( $auth_settings );
			if ( ! is_null( $result ) && ! is_wp_error( $result ) ) {
				if ( is_array( $result['email'] ) ) {
					$externally_authenticated_emails = $result['email'];
				} else {
					$externally_authenticated_emails[] = $result['email'];
				}
				$authenticated_by = $result['authenticated_by'];
			}
		}

		// Try OIDC authentication if it's enabled and we don't have a
		// successful login yet.
		if (
			isset( $auth_settings['oidc'] ) &&
			'1' === $auth_settings['oidc'] &&
			0 === count( $externally_authenticated_emails ) &&
			! is_wp_error( $result )
		) {
			$result = $this->custom_authenticate_oidc( $auth_settings );
			if ( ! is_null( $result ) && ! is_wp_error( $result ) ) {
				if ( is_array( $result['email'] ) ) {
					$externally_authenticated_emails = $result['email'];
				} else {
					$externally_authenticated_emails[] = $result['email'];
				}
				$authenticated_by = $result['authenticated_by'];
			}
		}

		// Try Google authentication if it's enabled and we don't have a
		// successful login yet.
		if (
			isset( $auth_settings['google'] ) &&
			'1' === $auth_settings['google'] &&
			0 === count( $externally_authenticated_emails ) &&
			! is_wp_error( $result )
		) {
			$result = $this->custom_authenticate_google( $auth_settings );
			if ( ! is_null( $result ) && ! is_wp_error( $result ) ) {
				if ( is_array( $result['email'] ) ) {
					$externally_authenticated_emails = $result['email'];
				} else {
					$externally_authenticated_emails[] = $result['email'];
				}
				$authenticated_by = $result['authenticated_by'];
			}
		}

		// Try CAS authentication if it's enabled and we don't have a
		// successful login yet.
		if (
			isset( $auth_settings['cas'] ) &&
			'1' === $auth_settings['cas'] &&
			0 === count( $externally_authenticated_emails ) &&
			! is_wp_error( $result )
		) {
			$result = $this->custom_authenticate_cas( $auth_settings );
			if ( ! is_null( $result ) && ! is_wp_error( $result ) ) {
				if ( is_array( $result['email'] ) ) {
					$externally_authenticated_emails = $result['email'];
				} else {
					$externally_authenticated_emails[] = $result['email'];
				}
				$authenticated_by = $result['authenticated_by'];
			}
		}

		// Try LDAP authentication if it's enabled and we don't have an
		// authenticated user yet.
		if (
			isset( $auth_settings['ldap'] ) &&
			'1' === $auth_settings['ldap'] &&
			0 === count( $externally_authenticated_emails ) &&
			! is_wp_error( $result )
		) {
			$result = $this->custom_authenticate_ldap( $auth_settings, $username, $password );
			if ( ! is_null( $result ) && ! is_wp_error( $result ) ) {
				if ( is_array( $result['email'] ) ) {
					$externally_authenticated_emails = $result['email'];
				} else {
					$externally_authenticated_emails[] = $result['email'];
				}
				$authenticated_by = $result['authenticated_by'];
			}
		}

		// If we don't have an externally authenticated user, either skip to
		// WordPress authentication (if WordPress logins are enabled), or return
		// an error (if WordPress logins are disabled and at least one external
		// service is enabled).
		if ( count( array_filter( $externally_authenticated_emails ) ) < 1 ) {
			if (
				array_key_exists( 'advanced_disable_wp_login', $auth_settings ) &&
				'1' === $auth_settings['advanced_disable_wp_login'] &&
				(
					( isset( $auth_settings['oauth2'] ) && '1' === $auth_settings['oauth2'] ) ||
					( isset( $auth_settings['oidc'] ) && '1' === $auth_settings['oidc'] ) ||
					( isset( $auth_settings['google'] ) && '1' === $auth_settings['google'] ) ||
					( isset( $auth_settings['cas'] ) && '1' === $auth_settings['cas'] ) ||
					( isset( $auth_settings['ldap'] ) && '1' === $auth_settings['ldap'] )
				)
			) {
				// Edge case: if WordPress logins are disabled but the username/email
				// attempting to login has been added to the list of users allowed to
				// bypass disabled logins, then allow the login (proceed to WordPress
				// authentication).
				if ( ! empty( $auth_settings['advanced_disable_wp_login_bypass_usernames'] ) ) {
					$bypass_usernames = explode( "\n", str_replace( "\r", '', $auth_settings['advanced_disable_wp_login_bypass_usernames'] ) );
					$bypass_users     = get_users( array(
						'login__in'   => $bypass_usernames,
						'count_total' => false,
					) );
					foreach ( $bypass_users as $bypass_user ) {
						if ( $bypass_user->user_login === $username || $bypass_user->user_email === $username ) {
							return null;
						}
					}
				}

				// Edge case: If we already received an error from one of our custom
				// authenticate functions (e.g., pending email verification), return
				// that error instead of the default error below.
				if ( is_wp_error( $result ) ) {
					return $result;
				}

				remove_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
				remove_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );

				$error = new \WP_Error();

				if ( empty( $username ) ) {
					$error->add( 'empty_username', __( '<strong>ERROR</strong>: The username field is empty.', 'authorizer' ) );
				}

				if ( empty( $password ) ) {
					$error->add( 'empty_password', __( '<strong>ERROR</strong>: The password field is empty.', 'authorizer' ) );
				}

				return $error;
			}

			return $result;
		}

		// Remove duplicate and blank emails, if any.
		$externally_authenticated_emails = array_filter( array_unique( $externally_authenticated_emails ) );

		/**
		 * If we've made it this far, we should have an externally
		 * authenticated user. The following should be set:
		 *   $externally_authenticated_emails
		 *   $authenticated_by
		 */

		// Look for an existing WordPress account matching the externally
		// authenticated user. Perform the match either by username or email.
		$link_on_username = false;
		if ( 'cas' === $authenticated_by ) {
			// Check the specific CAS server's link_on_username setting.
			$cas_server_id            = isset( $result['cas_server_id'] ) ? intval( $result['cas_server_id'] ) : 1;
			$suffix                   = $cas_server_id > 1 ? '_' . $cas_server_id : '';
			$cas_link_on_username_key = 'cas_link_on_username' . $suffix;
			if ( isset( $auth_settings[ $cas_link_on_username_key ] ) && 1 === intval( $auth_settings[ $cas_link_on_username_key ] ) ) {
				$link_on_username = true;
			}
		} elseif ( 'oauth2' === $authenticated_by ) {
			// Check the specific OAuth2 server's link_on_username setting.
			$oauth2_server_id            = isset( $result['oauth2_server_id'] ) ? intval( $result['oauth2_server_id'] ) : 1;
			$suffix                      = $oauth2_server_id > 1 ? '_' . $oauth2_server_id : '';
			$oauth2_link_on_username_key = 'oauth2_link_on_username' . $suffix;
			if ( isset( $auth_settings[ $oauth2_link_on_username_key ] ) && 1 === intval( $auth_settings[ $oauth2_link_on_username_key ] ) ) {
				$link_on_username = true;
			}
		} elseif ( 'oidc' === $authenticated_by ) {
			// Check the specific OIDC server's link_on_username setting.
			$oidc_server_id            = isset( $result['oidc_server_id'] ) ? intval( $result['oidc_server_id'] ) : 1;
			$suffix                    = $oidc_server_id > 1 ? '_' . $oidc_server_id : '';
			$oidc_link_on_username_key = 'oidc_link_on_username' . $suffix;
			if ( isset( $auth_settings[ $oidc_link_on_username_key ] ) && 1 === intval( $auth_settings[ $oidc_link_on_username_key ] ) ) {
				$link_on_username = true;
			}
		}

		if ( $link_on_username ) {
			// Get the external user's WordPress account by username. This is less
			// secure, but a user reported having an installation where a previous
			// CAS plugin had created over 9000 WordPress accounts without email
			// addresses. This option was created to support that case, and any
			// other CAS/OIDC servers where emails are not used as account identifiers.
			$user = get_user_by( 'login', $result['username'] );
		} else {
			// Get the external user's WordPress account by email address. This is
			// the normal behavior (and the most secure).
			foreach ( $externally_authenticated_emails as $externally_authenticated_email ) {
				$user = get_user_by( 'email', Helper::lowercase( $externally_authenticated_email ) );
				// Stop trying email addresses once we have found a match.
				if ( false !== $user ) {
					break;
				}
			}
		}

		// Always clean up OIDC session variables after authentication attempt,
		// regardless of user lookup result. This prevents session pollution if OIDC
		// authentication succeeds but user verification fails.
		// Note: oidc_redirect_to is preserved here and cleaned up later in
		// maybe_redirect_after_oidc_login() after it's used for the login redirect.
		if ( 'oidc' === $authenticated_by && PHP_SESSION_ACTIVE === session_status() ) {
			unset( $_SESSION['oidc_server_id'] );
		}

		// Check this external user's access against the access lists
		// (pending, approved, blocked).
		$check_user_access_result = Authorization::get_instance()->check_user_access(
			$user,
			$externally_authenticated_emails,
			$result
		);

		// Fail with message if there was an error creating/adding the user.
		if ( is_wp_error( $check_user_access_result ) || 0 === $check_user_access_result ) {
			// Clean up oidc_redirect_to if access check fails (redirect filter won't run).
			if ( 'oidc' === $authenticated_by && PHP_SESSION_ACTIVE === session_status() ) {
				unset( $_SESSION['oidc_redirect_to'] );
			}

			return $check_user_access_result;
		}

		// If we have a valid user from check_user_access(), log that user in.
		if ( get_class( $check_user_access_result ) === 'WP_User' ) {
			$user = $check_user_access_result;
		}

		// If this is an OIDC login, update OIDC user meta for the successfully
		// logged in user.
		if ( $user && 'oidc' === $authenticated_by ) {
			// Always store server ID if present (needed to determine which OIDC server was used).
			if ( isset( $result['oidc_server_id'] ) ) {
				update_user_meta( $user->ID, 'oidc_server_id', intval( $result['oidc_server_id'] ) );
			}
			// Store ID token only if present and non-empty (needed for RP-initiated logout).
			if ( ! empty( $result['oidc_id_token'] ) ) {
				update_user_meta( $user->ID, 'oidc_id_token', $result['oidc_id_token'] );
			}
		}

		// If this is an OAuth2 Azure login and "require verified email address" is
		// enabled, update OAuth2 user meta for the successfully logged in user if
		// it was set in a transient after verifying the email address.
		if ( $user && 'oauth2' === $authenticated_by ) {
			$oauth2_server_id    = isset( $result['oauth2_server_id'] ) ? intval( $result['oauth2_server_id'] ) : 1;
			$suffix              = $oauth2_server_id > 1 ? '_' . $oauth2_server_id : '';
			$oauth2_provider_key = 'oauth2_provider' . $suffix;
			if ( isset( $auth_settings[ $oauth2_provider_key ] ) && 'azure' === $auth_settings[ $oauth2_provider_key ] ) {
				$oid = get_transient( 'authorizer_oauth2_azure_oid_for_' . $user->user_email );
				$tid = get_transient( 'authorizer_oauth2_azure_tid_for_' . $user->user_email );
				// Copy transients to user meta.
				if ( ! empty( $oid ) && ! empty( $tid ) ) {
					update_user_meta( $user->ID, 'authorizer_oauth2_azure_oid_for_tid_' . $tid, $oid );
					delete_transient( 'authorizer_oauth2_azure_oid_for_' . $user->user_email );
					delete_transient( 'authorizer_oauth2_azure_tid_for_' . $user->user_email );
					delete_transient( 'authorizer_oauth2_azure_oid_' . $oid . '_tid_' . $tid . '_' . $oauth2_server_id );
				}
			}
		}

		// If this is an OAuth2 (generic) login and "require verified email address"
		// is not enabled, and "skip email verification" is not enabled, then update
		// OAuth2 user meta for the successfully logged in user if it was set in a
		// transient after verifying the email address.
		if ( $user && 'oauth2' === $authenticated_by ) {
			$oauth2_server_id              = isset( $result['oauth2_server_id'] ) ? intval( $result['oauth2_server_id'] ) : 1;
			$suffix                        = $oauth2_server_id > 1 ? '_' . $oauth2_server_id : '';
			$is_oauth2_generic_provider    = isset( $auth_settings[ 'oauth2_provider' . $suffix ] ) && 'generic' === $auth_settings[ 'oauth2_provider' . $suffix ];
			$oauth2_require_verified_email = $auth_settings[ 'oauth2_require_verified_email' . $suffix ] ?? '';
			// Allow constant or filter overrides of this option.
			$oauth2_dangerously_skip_email_verification = $auth_settings[ 'oauth2_dangerously_skip_email_verification' . $suffix ] ?? '';
			if ( defined( 'AUTHORIZER_OAUTH2_' . $oauth2_server_id . '_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' ) ) {
				$oauth2_dangerously_skip_email_verification = constant( 'AUTHORIZER_OAUTH2_' . $oauth2_server_id . '_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' );
			}
			// Also allow constant without server_id (applies to the first configured server).
			if ( 1 === $oauth2_server_id && defined( 'AUTHORIZER_OAUTH2_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' ) ) {
				$oauth2_dangerously_skip_email_verification = constant( 'AUTHORIZER_OAUTH2_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' );
			}
			/**
			 * Filters the Oauth2 Skip email verification option. A truthy value will skip verification.
			 *
			 * @since 3.9.0
			 *
			 * @param string $oauth2_dangerously_skip_email_verification  The existing Oauth2 Skip email verification option.
			 */
			$oauth2_dangerously_skip_email_verification = apply_filters( 'authorizer_oauth2_' . $oauth2_server_id . '_dangerously_skip_email_verification', $oauth2_dangerously_skip_email_verification );
			// Also allow filter without server_id (applies to the first configured server).
			if ( 1 === $oauth2_server_id ) {
				$oauth2_dangerously_skip_email_verification = apply_filters( 'authorizer_oauth2_dangerously_skip_email_verification', $oauth2_dangerously_skip_email_verification );
			}

			if ( $is_oauth2_generic_provider && '1' !== $oauth2_require_verified_email && empty( $oauth2_dangerously_skip_email_verification ) ) {
				$sub = get_transient( 'authorizer_oauth2_generic_sub_for_' . $user->user_email );
				$url = get_transient( 'authorizer_oauth2_generic_url_for_' . $user->user_email );
				// Copy transients to user meta.
				if ( ! empty( $sub ) && ! empty( $url ) ) {
					update_user_meta( $user->ID, 'authorizer_oauth2_generic_sub_for_url_' . substr( $url, 0, 98 ), $sub );
					delete_transient( 'authorizer_oauth2_generic_sub_for_' . $user->user_email );
					delete_transient( 'authorizer_oauth2_generic_url_for_' . $user->user_email );
					delete_transient( 'authorizer_oauth2_generic_sub_' . $sub . '_url_' . substr( $url, 0, 98 ) . '_' . $oauth2_server_id );
				}
			}
		}

		// If this is an OIDC login and "require verified email address" is not
		// enabled, and "skip email verification" is not enabled, then update OIDC
		// user meta for the successfully logged in user if it was set in a
		// transient after verifying the email address.
		if ( $user && 'oidc' === $authenticated_by ) {
			$oidc_server_id = isset( $result['oidc_server_id'] ) ? intval( $result['oidc_server_id'] ) : 1;
			$suffix         = $oidc_server_id > 1 ? '_' . $oidc_server_id : '';
			$oidc_require_verified_email = $auth_settings[ 'oidc_require_verified_email' . $suffix ] ?? '';
			// Allow constant or filter overrides of this option.
			$oidc_dangerously_skip_email_verification = $auth_settings[ 'oidc_dangerously_skip_email_verification' . $suffix ] ?? '';
			if ( defined( 'AUTHORIZER_OIDC_' . $oidc_server_id . '_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' ) ) {
				$oidc_dangerously_skip_email_verification = constant( 'AUTHORIZER_OIDC_' . $oidc_server_id . '_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' );
			}
			// Also allow constant without server_id (applies to the first configured server).
			if ( 1 === $oidc_server_id && defined( 'AUTHORIZER_OIDC_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' ) ) {
				$oidc_dangerously_skip_email_verification = constant( 'AUTHORIZER_OIDC_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' );
			}
			/**
			 * Filters the OIDC Skip email verification option. A truthy value will skip verification.
			 *
			 * @since 3.9.0
			 *
			 * @param string $oidc_dangerously_skip_email_verification  The existing OIDC Skip email verification option.
			 */
			$oidc_dangerously_skip_email_verification = apply_filters( 'authorizer_oidc_' . $oidc_server_id . '_dangerously_skip_email_verification', $oidc_dangerously_skip_email_verification );
			// Also allow filter without server_id (applies to the first configured server).
			if ( 1 === $oidc_server_id ) {
				$oidc_dangerously_skip_email_verification = apply_filters( 'authorizer_oidc_dangerously_skip_email_verification', $oidc_dangerously_skip_email_verification );
			}

			if ( '1' !== $oidc_require_verified_email && empty( $oidc_dangerously_skip_email_verification ) ) {
				$sub = get_transient( 'authorizer_oidc_sub_for_' . $user->user_email );
				$iss = get_transient( 'authorizer_oidc_iss_for_' . $user->user_email );
				// Copy transients to user meta.
				if ( ! empty( $sub ) && ! empty( $iss ) ) {
					update_user_meta( $user->ID, 'authorizer_oidc_sub_for_iss_' . substr( $iss, 0, 108 ), $sub );
					delete_transient( 'authorizer_oidc_sub_for_' . $user->user_email );
					delete_transient( 'authorizer_oidc_iss_for_' . $user->user_email );
					delete_transient( 'authorizer_oidc_sub_' . $sub . '_iss_' . substr( $iss, 0, 108 ) . '_' . $oidc_server_id );
				}
			}
		}

		// Integration: disable Cloudflare Turnstile verification from the
		// simple-cloudflare-turnstile plugin if it is activated (conflicts with
		// our redirects from external services). We assume that we dont't need bot
		// protection from this plugin after coming back from a successful external
		// service authentication.
		add_filter( 'cfturnstile_widget_disable', '__return_true' );

		// If we haven't exited yet, we have a valid/approved user, so authenticate them.
		return $user;
	}


	/**
	 * Validate this user's credentials against selected OAuth2 provider.
	 *
	 * @param  array $auth_settings Plugin settings.
	 * @return array|WP_Error       Array containing email, authenticated_by, first_name,
	 *                              last_name, and username strings for the successfully
	 *                              authenticated user, or WP_Error() object on failure,
	 *                              or null if not attempting an oauth2 login.
	 */
	protected function custom_authenticate_oauth2( $auth_settings ) {
		// Move on if oauth2 hasn't been requested here or OAuth2 server ID is invalid.
		if ( empty( $auth_settings['oauth2_num_servers'] ) ) {
			$auth_settings['oauth2_num_servers'] = 1;
		}

		// Workaround: because Azure doesn't let us specify a querystring in a
		// redirect_uri, we have to detect those redirects separately because we
		// can't include external=oauth2 or id={oauth_server_id} in the URL.
		// Instead, detect the absence of the `external` param, and the presence of
		// `code` and `state` params.
		if ( empty( $_GET['external'] ) && ! empty( $_GET['code'] ) && ! empty( $_GET['state'] ) ) {
			// Fetch the OAuth2 server id from the session variable created during the
			// initial request.
			if ( PHP_SESSION_ACTIVE !== session_status() ) {
				session_start();
			}
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput
			$_GET['id']       = $_SESSION['oauth2_server_id'] ?? 1;
			$_GET['external'] = 'oauth2';
		}

		// If this is an OAuth2 login attempt and the id param is missing, default
		// it to 1.
		if ( ! empty( $_GET['external'] ) && 'oauth2' === $_GET['external'] && empty( $_GET['id'] ) ) {
			$_GET['id'] = 1;
		}

		// phpcs:ignore WordPress.Security.NonceVerification
		if ( empty( $_GET['external'] ) || 'oauth2' !== $_GET['external'] || empty( $_GET['id'] ) || ! in_array( intval( $_GET['id'] ), range( 1, 20 ), true ) || intval( $_GET['id'] ) > intval( $auth_settings['oauth2_num_servers'] ) ) {
			return null;
		}

		// Get the OAuth2 server id (since multiple OAuth2 servers can be configured),
		// and the relevant settings for that server.
		// phpcs:ignore WordPress.Security.NonceVerification
		$oauth2_server_id              = empty( $_GET['id'] ) ? 1 : intval( $_GET['id'] );
		$suffix                        = $oauth2_server_id > 1 ? '_' . $oauth2_server_id : '';
		$oauth2_provider               = $auth_settings[ 'oauth2_provider' . $suffix ] ?? '';
		$oauth2_clientid               = $auth_settings[ 'oauth2_clientid' . $suffix ] ?? '';
		$oauth2_clientsecret           = $auth_settings[ 'oauth2_clientsecret' . $suffix ] ?? '';
		$oauth2_hosteddomain           = $auth_settings[ 'oauth2_hosteddomain' . $suffix ] ?? '';
		$oauth2_tenant_id              = $auth_settings[ 'oauth2_tenant_id' . $suffix ] ?? '';
		$oauth2_url_authorize          = $auth_settings[ 'oauth2_url_authorize' . $suffix ] ?? '';
		$oauth2_url_token              = $auth_settings[ 'oauth2_url_token' . $suffix ] ?? '';
		$oauth2_url_resource           = $auth_settings[ 'oauth2_url_resource' . $suffix ] ?? '';
		$oauth2_attr_username          = $auth_settings[ 'oauth2_attr_username' . $suffix ] ?? '';
		$oauth2_attr_email             = $auth_settings[ 'oauth2_attr_email' . $suffix ] ?? '';
		$oauth2_attr_first_name        = $auth_settings[ 'oauth2_attr_first_name' . $suffix ] ?? '';
		$oauth2_attr_last_name         = $auth_settings[ 'oauth2_attr_last_name' . $suffix ] ?? '';
		$oauth2_require_verified_email = $auth_settings[ 'oauth2_require_verified_email' . $suffix ] ?? '';
		$oauth2_link_on_username       = $auth_settings[ 'oauth2_link_on_username' . $suffix ] ?? '';

		// Allow constant or filter overrides of this option.
		$oauth2_dangerously_skip_email_verification = $auth_settings[ 'oauth2_dangerously_skip_email_verification' . $suffix ] ?? '';
		if ( defined( 'AUTHORIZER_OAUTH2_' . $oauth2_server_id . '_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' ) ) {
			$oauth2_dangerously_skip_email_verification = constant( 'AUTHORIZER_OAUTH2_' . $oauth2_server_id . '_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' );
		}
		// Also allow constant without server_id (applies to the first configured server).
		if ( 1 === $oauth2_server_id && defined( 'AUTHORIZER_OAUTH2_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' ) ) {
			$oauth2_dangerously_skip_email_verification = constant( 'AUTHORIZER_OAUTH2_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' );
		}
		/**
		 * Filters the Oauth2 Skip email verification option.
		 *
		 * @since 3.9.0
		 *
		 * @param string $oauth2_dangerously_skip_email_verification  The existing Oauth2 Skip email verification option.
		 */
		$oauth2_dangerously_skip_email_verification = apply_filters( 'authorizer_oauth2_' . $oauth2_server_id . '_dangerously_skip_email_verification', $oauth2_dangerously_skip_email_verification );
		// Also allow filter without server_id (applies to the first configured server).
		if ( 1 === $oauth2_server_id ) {
			$oauth2_dangerously_skip_email_verification = apply_filters( 'authorizer_oauth2_dangerously_skip_email_verification', $oauth2_dangerously_skip_email_verification );
		}

		// Fetch the Oauth2 Client ID (allow overrides from filter or constant).
		// Note: constant/filter overrides are only supported for a single OAuth2 server.
		if ( defined( 'AUTHORIZER_OAUTH2_CLIENT_ID' ) ) {
			$oauth2_clientid = \AUTHORIZER_OAUTH2_CLIENT_ID;
		}
		/**
		 * Filters the Oauth2 Client ID used by Authorizer to authenticate.
		 *
		 * @since 3.9.0
		 *
		 * @param string $oauth2_client_id  The stored Oauth2 Client ID.
		 */
		$oauth2_clientid = apply_filters( 'authorizer_oauth2_client_id', $oauth2_clientid );

		// Fetch the Oauth2 Client Secret (allow overrides from filter or constant).
		// Note: constant/filter overrides are only supported for a single OAuth2 server.
		if ( defined( 'AUTHORIZER_OAUTH2_CLIENT_SECRET' ) ) {
			$oauth2_clientsecret = \AUTHORIZER_OAUTH2_CLIENT_SECRET;
		}
		/**
		 * Filters the Oauth2 Client Secret used by Authorizer to authenticate.
		 *
		 * @since 3.6.1
		 *
		 * @param string $oauth2_client_secret  The stored Oauth2 Client Secret.
		 */
		$oauth2_clientsecret = apply_filters( 'authorizer_oauth2_client_secret', $oauth2_clientsecret );

		// Move on if required params aren't specified in settings.
		if (
			empty( $oauth2_clientid ) ||
			empty( $oauth2_clientsecret )
		) {
			return null;
		}

		// Build the redirectUri for the OAuth2 provider to redirect back to.
		// Note: omit the id param if it is 1 (default server) for backwards
		// compatibility with installations already configured before Authorizer
		// supported multiple OAuth2 servers (so it doesn't break existing
		// redirectUris authorized on the external service).
		$redirect_uri = site_url( '/wp-login.php?external=oauth2' );
		if ( $oauth2_server_id > 1 ) {
			$redirect_uri .= '&id=' . $oauth2_server_id;
		}
		if ( 'azure' === $oauth2_provider ) {
			// Microsoft Azure does not support querystrings in the redirectUri, so
			// we have to use the base wp-login.php URL. We save parameters in the
			// session instead (see below).
			$redirect_uri = site_url( '/wp-login.php' );
		}

		// Authenticate with GitHub.
		// See: https://github.com/thephpleague/oauth2-github.
		if ( 'github' === $oauth2_provider ) {
			if ( PHP_SESSION_ACTIVE !== session_status() ) {
				session_start();
			}
			$provider = new \League\OAuth2\Client\Provider\Github( array(
				'clientId'     => $oauth2_clientid,
				'clientSecret' => $oauth2_clientsecret,
				'redirectUri'  => $redirect_uri,
			) );

			// If we don't have an authorization code, then get one.
			if ( ! isset( $_REQUEST['code'] ) ) {
				$auth_url                = $provider->getAuthorizationUrl( array(
					'scope' => 'user:email',
				) );
				$_SESSION['oauth2state'] = $provider->getState();
				header( 'Location: ' . $auth_url );
				exit;

			} elseif ( empty( $_REQUEST['state'] ) || empty( $_SESSION['oauth2state'] ) || $_REQUEST['state'] !== $_SESSION['oauth2state'] ) {
				// Check state against previously stored one to mitigate CSRF attacks.
				unset( $_SESSION['oauth2state'] );
				exit;

			} else {
				// Try to get an access token (using the authorization code grant).
				try {
					$token = $provider->getAccessToken( 'authorization_code', array(
						'code' => $_REQUEST['code'],
					) );
				} catch ( \Exception $e ) {
					// Failed to get token; try again from the beginning. Usually a
					// bad_verification_code error. See: https://docs.github.com/en/free-pro-team@latest/developers/apps/troubleshooting-oauth-app-access-token-request-errors#bad-verification-code.
					$auth_url                = $provider->getAuthorizationUrl( array(
						'scope' => 'user:email',
					) );
					$_SESSION['oauth2state'] = $provider->getState();

					// Log the error for debugging.
					error_log( __( 'OAuth2 server returned an Exception. Details:', 'authorizer' ) ); // phpcs:ignore
					error_log( $e->getMessage() ); // phpcs:ignore

					// Also log the error to the Simple History plugin (if it is active).
					apply_filters(
						'simple_history_log_warning',
						__( 'OAuth2 server returned an Exception. Details:', 'authorizer' ),
						array(
							'error' => $e->getMessage(),
						)
					);

					header( 'Location: ' . $auth_url );
					exit;
				}

				try {
					// Look up user using token.
					$user       = $provider->getResourceOwner( $token );
					$attributes = $user->toArray();
					$email      = sanitize_email( $user->getEmail() );
					$username   = $user->getNickname();

					// If user has no public email, fetch all emails and use those.
					if ( empty( $email ) ) {
						$request              = $provider->getAuthenticatedRequest(
							'GET',
							$provider->getResourceOwnerDetailsUrl( $token ) . '/emails',
							$token
						);
						$attributes['emails'] = array_filter( array_map(
							function ( $entry ) {
								// Filter out empty or unverified email addresses.
								if ( empty( $entry['email'] ) || empty( $entry['verified'] ) ) {
									return false;
								}

								return sanitize_email( $entry['email'] );
							},
							(array) $provider->getParsedResponse( $request )
						) );
						$email                = $attributes['emails'];
					}
				} catch ( \Exception $e ) {
					// Failed to get user details.
					return null;
				}
			}
		} elseif ( 'azure' === $oauth2_provider ) {
			// Authenticate with the Microsoft Azure oauth2 client.
			// See: https://github.com/thenetworg/oauth2-azure.
			if ( PHP_SESSION_ACTIVE !== session_status() ) {
				session_start();
			}
			try {
				// Save the redirect URL for WordPress so we can restore it after a
				// successful login (note: we can't add the redirect_to querystring
				// param to the redirectUri param below because it won't match the
				// approved URI set in the Azure portal).
				$login_querystring = array();
				if ( isset( $_SERVER['QUERY_STRING'] ) ) {
					parse_str( $_SERVER['QUERY_STRING'], $login_querystring ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				}
				if ( isset( $login_querystring['redirect_to'] ) ) {
					$_SESSION['oauth2_redirect_to'] = $login_querystring['redirect_to'];
				}
				// Save the OAuth2 server id so we can restore it after a successful
				// login (note: we can't add the id querystring param to the redirectUri
				// param below because it won't match the approved URI set in the Azure
				// portal).
				$_SESSION['oauth2_server_id'] = $oauth2_server_id;

				$provider = new \TheNetworg\OAuth2\Client\Provider\Azure( array(
					'clientId'     => $oauth2_clientid,
					'clientSecret' => $oauth2_clientsecret,
					'redirectUri'  => $redirect_uri,
					'tenant'       => empty( $oauth2_tenant_id ) ? 'common' : $oauth2_tenant_id,
				) );
				// Use v2 API. Set to Azure::ENDPOINT_VERSION_1_0 to use v1 API.
				$provider->defaultEndPointVersion = \TheNetworg\OAuth2\Client\Provider\Azure::ENDPOINT_VERSION_2_0;

				$baseGraphUri    = $provider->getRootMicrosoftGraphUri( null );
				$provider->scope = 'openid profile email offline_access ' . $baseGraphUri . '/User.Read';
			} catch ( \Exception $e ) {
				// Invalid configuration, so this in not a successful login. Show error
				// message to user.
				return new \WP_Error( 'empty_username', $e->getMessage() );
			}

			// If we don't have an authorization code, then get one.
			if ( ! isset( $_REQUEST['code'] ) ) {
				try {
					$auth_url                = $provider->getAuthorizationUrl( array(
						'scope' => $provider->scope,
					) );
					$_SESSION['oauth2state'] = $provider->getState();
					header( 'Location: ' . $auth_url );
					exit;
				} catch ( \Exception $e ) {
					// Invalid configuration, so this in not a successful login. Show error
					// message to user.
					return new \WP_Error( 'empty_username', $e->getMessage() );
				}
			} elseif ( empty( $_REQUEST['state'] ) || empty( $_SESSION['oauth2state'] ) || $_REQUEST['state'] !== $_SESSION['oauth2state'] ) {
				// Check state against previously stored one to mitigate CSRF attacks.
				unset( $_SESSION['oauth2state'] );
				exit;
			} else {
				// Try to get an access token (using the authorization code grant).
				try {
					$token = $provider->getAccessToken( 'authorization_code', array(
						'code'  => $_REQUEST['code'],
						'scope' => $provider->scope,
					) );
				} catch ( \Exception $e ) {
					// Failed to get token; try again from the beginning.
					$auth_url                = $provider->getAuthorizationUrl( array(
						'scope' => $provider->scope,
					) );
					$_SESSION['oauth2state'] = $provider->getState();

					// Log the error for debugging.
					error_log( __( 'OAuth2 server returned an Exception. Details:', 'authorizer' ) ); // phpcs:ignore
					error_log( $e->getMessage() ); // phpcs:ignore

					// Also log the error to the Simple History plugin (if it is active).
					apply_filters(
						'simple_history_log_warning',
						__( 'OAuth2 server returned an Exception. Details:', 'authorizer' ),
						array(
							'error' => $e->getMessage(),
						)
					);

					header( 'Location: ' . $auth_url );
					exit;
				}

				try {
					// Look up user using token.
					$user       = $provider->getResourceOwner( $token );
					$attributes = $user->toArray();
					$email      = empty( $attributes['email'] ) ? '' : sanitize_email( $attributes['email'] );
					$username   = empty( $attributes['preferred_username'] ) ? '' : $attributes['preferred_username'];
				} catch ( \Exception $e ) {
					// Failed to get user details.
					return null;
				}

				// Validate the tenant ID if required.
				$tid = $user->getTenantId();
				$oid = $user->getId();
				if ( ! empty( $oauth2_tenant_id ) && 'common' !== $oauth2_tenant_id && $oauth2_tenant_id !== $tid ) {
						return new \WP_Error( 'oauth2_tenant_id_not_allowed', __( '<strong>ERROR</strong>: This Tenant ID is not allowed.', 'authorizer' ) );
				}

				// Enforce email verification if enabled, or if Tenant ID is "common" or empty.
				if ( '1' === $oauth2_require_verified_email || empty( $oauth2_tenant_id ) || 'common' === $oauth2_tenant_id ) {
					if ( empty( $email ) ) {
						return new \WP_Error( 'oauth2_email_not_verified', __( '<strong>ERROR</strong>: Email address must be verified to log in.', 'authorizer' ) );
					}

					$wpuser = get_user_by( 'email', $email );

					// First look for a transient that was set when they confirmed their
					// email (for return users, the values are moved to user meta).
					$verified_tid = get_transient( 'authorizer_oauth2_azure_tid_for_' . $email );
					$verified_oid = get_transient( 'authorizer_oauth2_azure_oid_for_' . $email );
					if ( ! empty( $wpuser ) && empty( $verified_tid ) ) {
						$verified_tid = $tid;
						$verified_oid = get_user_meta( $wpuser->ID, 'authorizer_oauth2_azure_oid_for_tid_' . $verified_tid, true );
					}

					// Send an email to validate the object ID of the logging in user
					// (skip if one was already sent; the transient lasts one hour, so a
					// user can receive at most 1 email per hour).
					$email_transient = get_transient( 'authorizer_oauth2_azure_oid_' . $oid . '_tid_' . $tid . '_' . $oauth2_server_id );
					if ( empty( $email_transient ) && ( empty( $verified_tid ) || empty( $verified_oid ) ) ) {
						// If there are no saved tenant ID or object ID, send a verification
						// email. After the user clicks the link in the email, they will
						// replay the authentication flow and end up here to check again.
						$args             = array(
							'action' => 'authorizer_oauth2_azure_verify_email',
							'tid'    => $tid,
							'oid'    => $oid,
							'server' => $oauth2_server_id,
							'email'  => $email,
							'token'  => wp_generate_uuid4(),
							'nonce'  => wp_create_nonce( 'authorizer_oauth2_azure_verify_email_nonce_oid_' . $oid ),
						);
						$verification_url = add_query_arg( $args, admin_url( 'admin-post.php' ) );
						set_transient( 'authorizer_oauth2_azure_oid_' . $oid . '_tid_' . $tid . '_' . $oauth2_server_id, $username . ' , ' . $email . ' , ' . $args['token'], HOUR_IN_SECONDS );
						wp_mail(
							$email,
							__( 'Action required: Verify your email address', 'authorizer' ),
							sprintf(
								/* translators: 1: Name of site 2: Site URL 3: Verification URL */
								__( "Someone (hopefully you) signed into the website at:\n\n%1\$s\n%2\$s\n\nIf this was you, please visit the following link to verify your email and finish signing in:\n%3\$s\n\nIf you did not just attempt to sign in, do not click this link; someone may be trying to access your account.\n", 'authorizer' ),
								get_bloginfo( 'name' ),
								get_bloginfo( 'url' ),
								$verification_url
							)
						);
						// Notify the user to check their email.
						return new \WP_Error(
							'oauth2_pending_verification',
							sprintf(
								/* translators: Email */
								__( '<strong>Email verification required</strong>: Please check your inbox (%s) for a verification email and click the link to finish signing in.', 'authorizer' ),
								$email
							)
						);
					} elseif ( $verified_oid !== $oid ) {
						// If the object ID doesn't match the Azure response, deny the login.
						return new \WP_Error( 'oauth2_email_not_verified', __( '<strong>ERROR</strong>: Email address must be verified to log in.', 'authorizer' ) );
					}
				}

				/**
				 * Filter the generic oauth2 authenticated user email.
				 *
				 * @param  string $email      Discovered email (or empty string).
				 *
				 * @param  array  $attributes Resource Owner attributes returned from oauth2 endpoint.
				 */
				$email = apply_filters( 'authorizer_oauth2_generic_authenticated_email', $email, $attributes );

				/**
				 * Filter the azure oauth2 authenticated user email.
				 *
				 * @param  string $email      Discovered email (or empty string).
				 *
				 * @param  array  $attributes Resource Owner attributes returned from oauth2 endpoint.
				 */
				$email = apply_filters( 'authorizer_oauth2_azure_authenticated_email', $email, $attributes );

				// Set the username to the email prefix (if we don't have one).
				if ( ! empty( $email ) && empty( $username ) ) {
					if ( is_array( $email ) && ! empty( $email[0] ) ) {
						$username = current( explode( '@', $email[0] ) );
					} else {
						$username = current( explode( '@', $email ) );
					}
				}
			}
		} elseif ( 'generic' === $oauth2_provider ) {
			// Authenticate with the generic oauth2 client.
			// See: https://github.com/thephpleague/oauth2-client.
			// Move on if required params aren't specified in settings.
			if (
				empty( $oauth2_url_authorize ) ||
				empty( $oauth2_url_token ) ||
				empty( $oauth2_url_resource )
			) {
				return null;
			}

			if ( PHP_SESSION_ACTIVE !== session_status() ) {
				session_start();
			}
			// Save the redirect URL for WordPress so we can restore it after a
			// successful login (note: many OAuth2 providers discard the param).
			$login_querystring = array();
			if ( isset( $_SERVER['QUERY_STRING'] ) ) {
				parse_str( $_SERVER['QUERY_STRING'], $login_querystring ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
			}
			if ( isset( $login_querystring['redirect_to'] ) ) {
				$_SESSION['oauth2_redirect_to'] = $login_querystring['redirect_to'];
			}

			$provider = new \League\OAuth2\Client\Provider\GenericProvider( array(
				'clientId'                => $oauth2_clientid,
				'clientSecret'            => $oauth2_clientsecret,
				'redirectUri'             => $redirect_uri,
				'urlAuthorize'            => $oauth2_url_authorize,
				'urlAccessToken'          => $oauth2_url_token,
				'urlResourceOwnerDetails' => $oauth2_url_resource,
			) );

			// If we don't have an authorization code, then get one.
			if ( ! isset( $_REQUEST['code'] ) ) {
				$auth_url = $provider->getAuthorizationUrl(
					/**
					 * Filter the parameters passed to the generic oauth2 authorization endpoint.
					 *
					 * @param array() $params Array of key/value pairs where keys represent
					 *                        a GET param and value is its value.
					 */
					apply_filters( 'authorizer_oauth2_generic_authorization_parameters', array() )
				);
				$_SESSION['oauth2state'] = $provider->getState();
				header( 'Location: ' . $auth_url );
				exit;
			} elseif ( empty( $_REQUEST['state'] ) || empty( $_SESSION['oauth2state'] ) || $_REQUEST['state'] !== $_SESSION['oauth2state'] ) {
				// Check state against previously stored one to mitigate CSRF attacks.
				unset( $_SESSION['oauth2state'] );
				exit;
			} else {
				// Try to get an access token (using the authorization code grant).
				try {
					$token = $provider->getAccessToken( 'authorization_code', array(
						'code' => $_REQUEST['code'],
					) );
				} catch ( \Exception $e ) {
					// Failed to get token; try again from the beginning.
					$auth_url = $provider->getAuthorizationUrl(
						/**
						 * Filter the parameters passed to the generic oauth2 authorization endpoint.
						 *
						 * @param array() $params Array of key/value pairs where keys represent
						 *                        a GET param and value is its value.
						 */
						apply_filters( 'authorizer_oauth2_generic_authorization_parameters', array() )
					);
					$_SESSION['oauth2state'] = $provider->getState();

					// Log the error for debugging.
					error_log( __( 'OAuth2 server returned an Exception. Details:', 'authorizer' ) ); // phpcs:ignore
					error_log( $e->getMessage() ); // phpcs:ignore

					// Also log the error to the Simple History plugin (if it is active).
					apply_filters(
						'simple_history_log_warning',
						__( 'OAuth2 server returned an Exception. Details:', 'authorizer' ),
						array(
							'error' => $e->getMessage(),
						)
					);

					header( 'Location: ' . $auth_url );
					exit;
				}

				try {
					// Look up user using token.
					$user       = $provider->getResourceOwner( $token );
					$attributes = $user->toArray();
					$sub        = empty( $attributes['sub'] ) ? '' : $attributes['sub'];
					$email      = empty( $attributes['email'] ) ? '' : sanitize_email( $attributes['email'] );
					$username   = empty( $attributes['preferred_username'] ) ? '' : $attributes['preferred_username'];
				} catch ( \Exception $e ) {
					// Failed to get user details.
					return null;
				}

				// Get custom username attribute, if specified (handle string or array results from attribute).
				if ( ! empty( $oauth2_attr_username ) && ! empty( $attributes[ $oauth2_attr_username ] ) ) {
					if ( is_string( $attributes[ $oauth2_attr_username ] ) ) {
						$username = trim( $attributes[ $oauth2_attr_username ] );
					} elseif ( is_array( $attributes[ $oauth2_attr_username ] ) ) {
						$username = trim( array_shift( $attributes[ $oauth2_attr_username ] ) );
					}
				}

				// Get custom email attribute, if specified.
				if ( ! empty( $oauth2_attr_email ) && ! empty( $attributes[ $oauth2_attr_email ] ) ) {
					if ( is_string( $attributes[ $oauth2_attr_email ] ) ) {
						$email = sanitize_email( trim( $attributes[ $oauth2_attr_email ] ) );
					} elseif ( is_array( $attributes[ $oauth2_attr_email ] ) ) {
						$email = array_filter( array_map( 'sanitize_email', $attributes[ $oauth2_attr_email ] ) );
					}
				}

				// Enforce verified_email claim if required.
				if ( '1' === $oauth2_require_verified_email ) {
					if ( ! Helper::isVariantOfJSONTrue( $attributes['email_verified'] ?? false ) ) {
						return new \WP_Error( 'oauth2_email_not_verified', __( '<strong>ERROR</strong>: Email address must be verified to log in.', 'authorizer' ) );
					}
				}

				// Manually perform email verification if verified_email claim is not
				// required and "skip email verification" option has not been explicitly
				// set.
				if ( '1' !== $oauth2_require_verified_email && empty( $oauth2_dangerously_skip_email_verification ) ) {
					if ( empty( $sub ) ) {
						return new \WP_Error( 'oauth2_missing_sub_claim', __( '<strong>ERROR</strong>: The OAuth2 provider is missing the required subject claim ("sub").', 'authorizer' ) );
					}

					if ( empty( $email ) ) {
						return new \WP_Error( 'oauth2_email_not_verified', __( '<strong>ERROR</strong>: Email address must be verified to log in.', 'authorizer' ) );
					}

					$wpuser = get_user_by( 'email', $email );

					// First look for a transient that was set when they confirmed their
					// email (for return users, the values are moved to user meta).
					$verified_url = get_transient( 'authorizer_oauth2_generic_url_for_' . $email );
					$verified_sub = get_transient( 'authorizer_oauth2_generic_sub_for_' . $email );
					if ( ! empty( $wpuser ) && empty( $verified_url ) ) {
						$verified_url = $oauth2_url_authorize;
						$verified_sub = get_user_meta( $wpuser->ID, 'authorizer_oauth2_generic_sub_for_url_' . substr( $verified_url, 0, 98 ), true );
					}

					// Send an email to validate the object ID of the logging in user
					// (skip if one was already sent; the transient lasts one hour, so a
					// user can receive at most 1 email per hour).
					$email_transient = get_transient( 'authorizer_oauth2_generic_sub_' . $sub . '_url_' . substr( $oauth2_url_authorize, 0, 98 ) . '_' . $oauth2_server_id );
					if ( empty( $email_transient ) && ( empty( $verified_url ) || empty( $verified_sub ) ) ) {
						// If there are no saved authorization url or subject claim, send a
						// verification email. After the user clicks the link in the email,
						// they will replay the authentication flow and end up here to check
						// again.
						$args             = array(
							'action' => 'authorizer_oauth2_generic_verify_email',
							'url'    => $oauth2_url_authorize,
							'sub'    => $sub,
							'server' => $oauth2_server_id,
							'email'  => $email,
							'token'  => wp_generate_uuid4(),
							'nonce'  => wp_create_nonce( 'authorizer_oauth2_generic_verify_email_nonce_sub_' . $sub ),
						);
						$verification_url = add_query_arg( $args, admin_url( 'admin-post.php' ) );
						set_transient( 'authorizer_oauth2_generic_sub_' . $sub . '_url_' . substr( $oauth2_url_authorize, 0, 98 ) . '_' . $oauth2_server_id, $username . ' , ' . $email . ' , ' . $args['token'], HOUR_IN_SECONDS );
						wp_mail(
							$email,
							__( 'Action required: Verify your email address', 'authorizer' ),
							sprintf(
								/* translators: 1: Name of site 2: Site URL 3: Verification URL */
								__( "Someone (hopefully you) signed into the website at:\n\n%1\$s\n%2\$s\n\nIf this was you, please visit the following link to verify your email and finish signing in:\n%3\$s\n\nIf you did not just attempt to sign in, do not click this link; someone may be trying to access your account.\n", 'authorizer' ),
								get_bloginfo( 'name' ),
								get_bloginfo( 'url' ),
								$verification_url
							)
						);
						// Notify the user to check their email.
						return new \WP_Error(
							'oauth2_pending_verification',
							sprintf(
								/* translators: Email */
								__( '<strong>Email verification required</strong>: Please check your inbox (%s) for a verification email and click the link to finish signing in.', 'authorizer' ),
								$email
							)
						);
					} elseif ( empty( $verified_sub ) || $verified_sub !== $sub ) {
						// If the subject claim is empty or doesn't match the response, deny
						// the login and delete the transients granting access (in case a
						// legitimate user clicked the link in an email triggered by an
						// impersonator).
						delete_transient( 'authorizer_oauth2_generic_url_for_' . $email );
						delete_transient( 'authorizer_oauth2_generic_sub_for_' . $email );
						return new \WP_Error( 'oauth2_email_not_verified', __( '<strong>ERROR</strong>: Email address must be verified to log in.', 'authorizer' ) );
					}
				}

				/**
				 * Filter the generic oauth2 authenticated user email.
				 *
				 * @param  string|array $email      Discovered email or array of emails (or empty string).
				 * @param  array        $attributes Resource Owner attributes returned from oauth2 endpoint.
				 */
				$email = apply_filters( 'authorizer_oauth2_generic_authenticated_email', $email, $attributes );

				// Set the username (if we don't have one) to the email prefix.
				if ( ! empty( $email ) && empty( $username ) ) {
					if ( is_array( $email ) && ! empty( $email[0] ) ) {
						$username = current( explode( '@', $email[0] ) );
					} else {
						$username = current( explode( '@', $email ) );
					}
				}
			}
		} else {
			// Move on if a supported provider wasn't selected.
			return null;
		}

		// Make sure email is lowercase.
		if ( is_array( $email ) ) {
			$externally_authenticated_email = array();
			foreach ( $email as $external_email ) {
				$externally_authenticated_email[] = Helper::lowercase( $external_email );
			}
		} else {
			$externally_authenticated_email = array_filter( array( Helper::lowercase( $email ) ) );
		}

		// Email address is normally required, unless configured to link on username
		// (less secure).
		if ( '1' !== $oauth2_link_on_username ) {
			// Move on if no emails were found.
			if ( empty( $externally_authenticated_email ) ) {
				return null;
			}

			/**
			 * Fail if hosteddomain param is set and the logging in user's email address
			 * doesn't match the allowed hosted domain.
			 */
			if (
				array_key_exists( 'oauth2_hosteddomain', $auth_settings ) &&
				strlen( $oauth2_hosteddomain ) > 0
			) {
				// Allow multiple whitelisted domains.
				$oauth2_hosteddomains = explode( "\n", str_replace( "\r", '', $oauth2_hosteddomain ) );
				$valid_domain         = false;
				foreach ( $externally_authenticated_email as $email ) {
					$email_domain = substr( strrchr( $email, '@' ), 1 );
					if ( in_array( $email_domain, $oauth2_hosteddomains, true ) ) {
						$valid_domain = true;
					}
				}
				if ( ! $valid_domain ) {
					$this->custom_logout();
					return new \WP_Error( 'invalid_oauth2_login', __( 'Email address does not match the allowed hosted domain', 'authorizer' ) );
				}
			}
		} elseif ( empty( $username ) ) {
			// When linking by username, username is required.
			return new \WP_Error( 'oauth2_no_username', __( '<strong>ERROR</strong>: OAuth2 provider did not return a username.', 'authorizer' ) );
		}

		// Get user first name (handle string or array results from attribute).
		$first_name             = '';
		$oauth2_attr_first_name = $oauth2_attr_first_name ?? '';
		if ( ! empty( $oauth2_attr_first_name ) && ! empty( $attributes[ $oauth2_attr_first_name ] ) ) {
			if ( is_string( $attributes[ $oauth2_attr_first_name ] ) ) {
				$first_name = $attributes[ $oauth2_attr_first_name ];
			} elseif ( is_array( $attributes[ $oauth2_attr_first_name ] ) ) {
				$first_name = trim( implode( ' ', $attributes[ $oauth2_attr_first_name ] ) );
			}
		}

		// Get user last name (handle string or array results from attribute).
		$last_name             = '';
		$oauth2_attr_last_name = $oauth2_attr_last_name ?? '';
		if ( ! empty( $oauth2_attr_last_name ) && ! empty( $attributes[ $oauth2_attr_last_name ] ) ) {
			if ( is_string( $attributes[ $oauth2_attr_last_name ] ) ) {
				$last_name = $attributes[ $oauth2_attr_last_name ];
			} elseif ( is_array( $attributes[ $oauth2_attr_last_name ] ) ) {
				$last_name = trim( implode( ' ', $attributes[ $oauth2_attr_last_name ] ) );
			}
		}

		return array(
			'email'             => $externally_authenticated_email,
			'username'          => sanitize_user( $username ),
			'first_name'        => $first_name,
			'last_name'         => $last_name,
			'authenticated_by'  => 'oauth2',
			'oauth2_provider'   => $oauth2_provider,
			'oauth2_attributes' => $attributes,
			'oauth2_server_id'  => $oauth2_server_id,
		);
	}

	/**
	 * Validate this user's credentials against OIDC provider.
	 *
	 * @param  array $auth_settings Plugin settings.
	 * @return array|WP_Error       Array containing email, authenticated_by, first_name,
	 *                              last_name, and username strings for the successfully
	 *                              authenticated user, or WP_Error() object on failure,
	 *                              or null if not attempting an OIDC login.
	 */
	protected function custom_authenticate_oidc( $auth_settings ) {
		// Move on if oidc hasn't been requested here or OIDC server ID is invalid.
		if ( empty( $auth_settings['oidc_num_servers'] ) ) {
			$auth_settings['oidc_num_servers'] = 1;
		}

		// Workaround: because some OIDC providers don't let us specify a querystring in a
		// redirect_uri, we have to detect those redirects separately because we
		// can't include external=oidc or id={oidc_server_id} in the URL.
		// Instead, detect the absence of the `external` param, and the presence of
		// `code` and `state` params (OIDC uses authorization code flow).
		if ( empty( $_GET['external'] ) && ! empty( $_GET['code'] ) && ! empty( $_GET['state'] ) ) {
			// Fetch the OIDC server id from the session variable created during the
			// initial request.
			if ( PHP_SESSION_ACTIVE !== session_status() ) {
				session_start();
			}
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput
			$_GET['id']       = $_SESSION['oidc_server_id'] ?? 1;
			$_GET['external'] = 'oidc';
		}

		// If this is an OIDC login attempt and the id param is missing, default
		// it to 1.
		if ( ! empty( $_GET['external'] ) && 'oidc' === $_GET['external'] && empty( $_GET['id'] ) ) {
			$_GET['id'] = 1;
		}

		// phpcs:ignore WordPress.Security.NonceVerification
		if ( empty( $_GET['external'] ) || 'oidc' !== $_GET['external'] || empty( $_GET['id'] ) || ! in_array( intval( $_GET['id'] ), range( 1, 20 ), true ) || intval( $_GET['id'] ) > intval( $auth_settings['oidc_num_servers'] ) ) {
			return null;
		}

		// Get the OIDC server id (since multiple OIDC servers can be configured),
		// and the relevant settings for that server.
		// phpcs:ignore WordPress.Security.NonceVerification
		$oidc_server_id              = empty( $_GET['id'] ) ? 1 : intval( $_GET['id'] );
		$suffix                      = $oidc_server_id > 1 ? '_' . $oidc_server_id : '';
		$oidc_issuer                 = $auth_settings[ 'oidc_issuer' . $suffix ] ?? '';
		$oidc_client_id              = $auth_settings[ 'oidc_client_id' . $suffix ] ?? '';
		$oidc_client_secret          = $auth_settings[ 'oidc_client_secret' . $suffix ] ?? '';
		$oidc_scopes                 = $auth_settings[ 'oidc_scopes' . $suffix ] ?? 'openid email profile';
		$oidc_prompt                 = $auth_settings[ 'oidc_prompt' . $suffix ] ?? '';
		$oidc_login_hint             = $auth_settings[ 'oidc_login_hint' . $suffix ] ?? '';
		$oidc_max_age                = $auth_settings[ 'oidc_max_age' . $suffix ] ?? '';
		$oidc_attr_username          = $auth_settings[ 'oidc_attr_username' . $suffix ] ?? 'preferred_username';
		$oidc_attr_email             = $auth_settings[ 'oidc_attr_email' . $suffix ] ?? 'email';
		$oidc_attr_first_name        = $auth_settings[ 'oidc_attr_first_name' . $suffix ] ?? 'given_name';
		$oidc_attr_last_name         = $auth_settings[ 'oidc_attr_last_name' . $suffix ] ?? 'family_name';
		$oidc_force_auth_method      = $auth_settings[ 'oidc_force_auth_method' . $suffix ] ?? '';
		$oidc_require_verified_email = $auth_settings[ 'oidc_require_verified_email' . $suffix ] ?? '';
		$oidc_link_on_username       = $auth_settings[ 'oidc_link_on_username' . $suffix ] ?? '';
		$oidc_hosteddomain           = $auth_settings[ 'oidc_hosteddomain' . $suffix ] ?? '';

		// Allow constant or filter overrides of this option.
		$oidc_dangerously_skip_email_verification = $auth_settings[ 'oidc_dangerously_skip_email_verification' . $suffix ] ?? '';
		if ( defined( 'AUTHORIZER_OIDC_' . $oidc_server_id . '_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' ) ) {
			$oidc_dangerously_skip_email_verification = constant( 'AUTHORIZER_OIDC_' . $oidc_server_id . '_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' );
		}
		// Also allow constant without server_id (applies to the first configured server).
		if ( 1 === $oidc_server_id && defined( 'AUTHORIZER_OIDC_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' ) ) {
			$oidc_dangerously_skip_email_verification = constant( 'AUTHORIZER_OIDC_DANGEROUSLY_SKIP_EMAIL_VERIFICATION' );
		}
		/**
		 * Filters the OIDC Skip email verification option.
		 *
		 * @since 3.9.0
		 *
		 * @param string $oidc_dangerously_skip_email_verification  The existing OIDC Skip email verification option.
		 */
		$oidc_dangerously_skip_email_verification = apply_filters( 'authorizer_oidc_' . $oidc_server_id . '_dangerously_skip_email_verification', $oidc_dangerously_skip_email_verification );
		// Also allow filter without server_id (applies to the first configured server).
		if ( 1 === $oidc_server_id ) {
			$oidc_dangerously_skip_email_verification = apply_filters( 'authorizer_oidc_dangerously_skip_email_verification', $oidc_dangerously_skip_email_verification );
		}

		// Fetch the OIDC Client ID (allow overrides from filter or constant).
		// Note: constant/filter overrides are only supported for a single OIDC server.
		if ( 1 === $oidc_server_id && defined( 'AUTHORIZER_OIDC_CLIENT_ID' ) ) {
			$oidc_client_id = \AUTHORIZER_OIDC_CLIENT_ID;
		}
		/**
		 * Filters the OIDC Client ID used by Authorizer to authenticate.
		 *
		 * @since 3.11.0
		 *
		 * @param string $oidc_client_id  The stored OIDC Client ID.
		 */
		if ( 1 === $oidc_server_id ) {
			$oidc_client_id = apply_filters( 'authorizer_oidc_client_id', $oidc_client_id );
		}

		// Fetch the OIDC Client Secret (allow overrides from filter or constant).
		// Note: constant/filter overrides are only supported for a single OIDC server.
		if ( 1 === $oidc_server_id && defined( 'AUTHORIZER_OIDC_CLIENT_SECRET' ) ) {
			$oidc_client_secret = \AUTHORIZER_OIDC_CLIENT_SECRET;
		}
		/**
		 * Filters the OIDC Client Secret used by Authorizer to authenticate.
		 *
		 * @since 3.11.0
		 *
		 * @param string $oidc_client_secret  The stored OIDC Client Secret.
		 */
		if ( 1 === $oidc_server_id ) {
			$oidc_client_secret = apply_filters( 'authorizer_oidc_client_secret', $oidc_client_secret );
		}

		// Move on if required params aren't specified in settings.
		if (
			empty( $oidc_issuer ) ||
			empty( $oidc_client_id ) ||
			empty( $oidc_client_secret )
		) {
			return null;
		}

		// Build the redirectUri for the OIDC provider to redirect back to.
		// Note: omit the id param if it is 1 (default server) for consistency with
		// the CAS and OAuth2 implementations.
		$redirect_uri = site_url( '/wp-login.php?external=oidc' );
		if ( $oidc_server_id > 1 ) {
			$redirect_uri .= '&id=' . $oidc_server_id;
		}

		// Start session for state/nonce/PKCE storage.
		if ( PHP_SESSION_ACTIVE !== session_status() ) {
			session_start();
		}

		// Save redirect_to parameter if present.
		if ( ! empty( $_GET['redirect_to'] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification
			$_SESSION['oidc_redirect_to'] = sanitize_url( wp_unslash( $_GET['redirect_to'] ) );
		}

		// Initialize jumbojett OIDC client.
		try {
			$oidc = new \Jumbojett\OpenIDConnectClient(
				$oidc_issuer,
				$oidc_client_id,
				$oidc_client_secret
			);

			// Use a specified auth method if provided and valid (note: some providers
			// like Okta will fail with "Error 'invalid_request' received from IdP:
			// Cannot supply multiple client credentials. Use one of the following:
			// credentials in the Authorization header, credentials in the post body,
			// or a client_assertion in the post body" because the underlying OIDC
			// client by default provides the Client ID in both the Authorization
			// header and the post body).
			if ( ! empty( $oidc_force_auth_method ) && in_array( $oidc_force_auth_method, array( 'client_secret_basic', 'client_secret_post', 'client_secret_jwt', 'private_key_jwt' ), true ) ) {
				$oidc->setTokenEndpointAuthMethodsSupported( array( $oidc_force_auth_method ) );
			}

			// Set redirect URL.
			$oidc->setRedirectURL( $redirect_uri );

			// Save the OIDC server id so we can restore it after a successful
			// login (note: we can't add the id querystring param to the redirectUri
			// param above because some providers won't match the approved URI set in their portal).
			$_SESSION['oidc_server_id'] = $oidc_server_id;

			// Enable PKCE with S256.
			$oidc->setCodeChallengeMethod( 'S256' );

			// Add scopes.
			$scopes = array_filter( array_map( 'trim', explode( ' ', $oidc_scopes ) ) );
			if ( empty( $scopes ) ) {
				$scopes = array( 'openid', 'email', 'profile' );
			}
			$oidc->addScope( $scopes );

			// Add optional parameters.
			if ( ! empty( $oidc_prompt ) ) {
				$oidc->addAuthParam( array( 'prompt' => $oidc_prompt ) );
			}
			if ( ! empty( $oidc_login_hint ) ) {
				$oidc->addAuthParam( array( 'login_hint' => $oidc_login_hint ) );
			}
			if ( ! empty( $oidc_max_age ) ) {
				$oidc->addAuthParam( array( 'max_age' => $oidc_max_age ) );
			}

			// Authenticate (library handles PKCE, nonce, state).
			$oidc->authenticate();

			// Get ID token for RP-initiated logout (will be stored in user meta after user is found).
			$id_token = $oidc->getIdToken();

			// Get user info from userinfo endpoint (if available).
			// Convert stdClass object to array to match codebase pattern (like OAuth2).
			$user_info = array();
			try {
				$user_info = (array) $oidc->requestUserInfo();
			} catch ( \Exception $e ) {
				// Userinfo endpoint may not be available or may fail, continue with ID token.
			}

			// Also get ID token payload (email is often in ID token).
			$id_token_payload = array();
			try {
				$id_token_payload_obj = $oidc->getIdTokenPayload();
				if ( $id_token_payload_obj ) {
					$id_token_payload = (array) $id_token_payload_obj;
				}
			} catch ( \Exception $e ) {
				// ID token payload unavailable.
			}

			// Get the issuer and subject claims from the verified claims response.
			$verified_claims = $oidc->getVerifiedClaims();
			$iss             = empty( $verified_claims->iss ) ? '' : $verified_claims->iss;
			$sub             = empty( $verified_claims->sub ) ? '' : $verified_claims->sub;

			// Merge ID token claims with userinfo (userinfo takes precedence).
			$user_info = array_merge( $id_token_payload, $user_info );

			// Extract email.
			$email = '';
			if ( ! empty( $oidc_attr_email ) && ! empty( $user_info[ $oidc_attr_email ] ) ) {
				$email = Helper::lowercase( sanitize_email( $user_info[ $oidc_attr_email ] ) );
			} elseif ( ! empty( $user_info['email'] ) ) {
				$email = Helper::lowercase( sanitize_email( $user_info['email'] ) );
			}

			// Extract username.
			$username = '';
			if ( ! empty( $oidc_attr_username ) && ! empty( $user_info[ $oidc_attr_username ] ) ) {
				$username = sanitize_user( $user_info[ $oidc_attr_username ] );
			} elseif ( ! empty( $user_info['preferred_username'] ) ) {
				$username = sanitize_user( $user_info['preferred_username'] );
			} elseif ( ! empty( $user_info['sub'] ) ) {
				$username = sanitize_user( $user_info['sub'] );
			}

			// If linking by username is enabled, email is optional.
			// Otherwise, email is required.
			if ( '1' !== $oidc_link_on_username ) {
				if ( empty( $email ) ) {
					// Clean up session variables before returning error.
					\Authorizer\Options\External\Oidc::get_instance()->maybe_unset_oidc_session_vars();
					return new \WP_Error( 'oidc_no_email', __( '<strong>ERROR</strong>: OIDC provider did not return an email address.', 'authorizer' ) );
				}

				// Enforce email_verified claim if required.
				if ( '1' === $oidc_require_verified_email ) {
					if ( ! Helper::isVariantOfJSONTrue( $user_info['email_verified'] ?? false ) ) {
						// Clean up session variables before returning error.
						\Authorizer\Options\External\Oidc::get_instance()->maybe_unset_oidc_session_vars();
						return new \WP_Error( 'oidc_email_not_verified', __( '<strong>ERROR</strong>: Email address must be verified to log in.', 'authorizer' ) );
					}
				}

				// Manually perform email verification if verified_email claim is not
				// required and "skip email verification" option has not been explicitly
				// set.
				if ( '1' !== $oidc_require_verified_email && empty( $oidc_dangerously_skip_email_verification ) ) {
					if ( empty( $email ) ) {
						return new \WP_Error( 'oidc_email_not_verified', __( '<strong>ERROR</strong>: Email address must be verified to log in.', 'authorizer' ) );
					}

					$wpuser = get_user_by( 'email', $email );

					// First look for a transient that was set when they confirmed their
					// email (for return users, the values are moved to user meta).
					$verified_iss = get_transient( 'authorizer_oidc_iss_for_' . $email );
					$verified_sub = get_transient( 'authorizer_oidc_sub_for_' . $email );
					if ( ! empty( $wpuser ) && empty( $verified_iss ) ) {
						$verified_iss = $iss;
						$verified_sub = get_user_meta( $wpuser->ID, 'authorizer_oidc_sub_for_iss_' . substr( $verified_iss, 0, 108 ), true );
					}

					// Send an email to validate the object ID of the logging in user
					// (skip if one was already sent; the transient lasts one hour, so a
					// user can receive at most 1 email per hour).
					$email_transient = get_transient( 'authorizer_oidc_sub_' . $sub . '_iss_' . substr( $iss, 0, 108 ) . '_' . $oidc_server_id );
					if ( empty( $email_transient ) && ( empty( $verified_iss ) || empty( $verified_sub ) ) ) {
						// If there are no saved iss or subject claims, send a verification
						// email. After the user clicks the link in the email, they will
						// replay the authentication flow and end up here to check again.
						$args             = array(
							'action' => 'authorizer_oidc_verify_email',
							'iss'    => $iss,
							'sub'    => $sub,
							'server' => $oidc_server_id,
							'email'  => $email,
							'token'  => wp_generate_uuid4(),
							'nonce'  => wp_create_nonce( 'authorizer_oidc_verify_email_nonce_sub_' . $sub ),
						);
						$verification_url = add_query_arg( $args, admin_url( 'admin-post.php' ) );
						set_transient( 'authorizer_oidc_sub_' . $sub . '_iss_' . substr( $iss, 0, 108 ) . '_' . $oidc_server_id, $username . ' , ' . $email . ' , ' . $args['token'], HOUR_IN_SECONDS );
						wp_mail(
							$email,
							__( 'Action required: Verify your email address', 'authorizer' ),
							sprintf(
								/* translators: 1: Name of site 2: Site URL 3: Verification URL */
								__( "Someone (hopefully you) signed into the website at:\n\n%1\$s\n%2\$s\n\nIf this was you, please visit the following link to verify your email and finish signing in:\n%3\$s\n\nIf you did not just attempt to sign in, do not click this link; someone may be trying to access your account.\n", 'authorizer' ),
								get_bloginfo( 'name' ),
								get_bloginfo( 'url' ),
								$verification_url
							)
						);
						// Notify the user to check their email.
						return new \WP_Error(
							'oidc_pending_verification',
							sprintf(
								/* translators: Email */
								__( '<strong>Email verification required</strong>: Please check your inbox (%s) for a verification email and click the link to finish signing in.', 'authorizer' ),
								$email
							)
						);
					} elseif ( $verified_sub !== $sub ) {
						// If the subject claim doesn't match the response, deny the login
						// and delete the transients granting access (in case a legitimate
						// user clicked the link in an email triggered by an impersonator).
						delete_transient( 'authorizer_oidc_iss_for_' . $email );
						delete_transient( 'authorizer_oidc_sub_for_' . $email );
						return new \WP_Error( 'oidc_email_not_verified', __( '<strong>ERROR</strong>: Email address must be verified to log in.', 'authorizer' ) );
					}
				}

				// Enforce hosted domain allowlist if configured.
				if ( ! empty( $oidc_hosteddomain ) ) {
					$allowed_domains = array_filter( array_map( 'trim', explode( "\n", str_replace( "\r", '', $oidc_hosteddomain ) ) ) );
					$email_domain    = substr( strrchr( $email, '@' ), 1 );
					if ( ! in_array( $email_domain, $allowed_domains, true ) ) {
						// Clean up session variables before returning error.
						\Authorizer\Options\External\Oidc::get_instance()->maybe_unset_oidc_session_vars();
						return new \WP_Error( 'oidc_domain_not_allowed', __( '<strong>ERROR</strong>: Your email domain is not allowed to log in.', 'authorizer' ) );
					}
				}

				// Fallback username to email username part if username is empty.
				if ( empty( $username ) ) {
					$username = sanitize_user( substr( $email, 0, strpos( $email, '@' ) ) );
				}
			} elseif ( empty( $username ) ) {
				// When linking by username, username is required.
				// Clean up session variables before returning error.
				\Authorizer\Options\External\Oidc::get_instance()->maybe_unset_oidc_session_vars();
				return new \WP_Error( 'oidc_no_username', __( '<strong>ERROR</strong>: OIDC provider did not return a username.', 'authorizer' ) );
			}

			// Extract first name.
			$first_name = '';
			if ( ! empty( $oidc_attr_first_name ) && ! empty( $user_info[ $oidc_attr_first_name ] ) ) {
				$first_name = sanitize_text_field( $user_info[ $oidc_attr_first_name ] );
			} elseif ( ! empty( $user_info['given_name'] ) ) {
				$first_name = sanitize_text_field( $user_info['given_name'] );
			}

			// Extract last name.
			$last_name = '';
			if ( ! empty( $oidc_attr_last_name ) && ! empty( $user_info[ $oidc_attr_last_name ] ) ) {
				$last_name = sanitize_text_field( $user_info[ $oidc_attr_last_name ] );
			} elseif ( ! empty( $user_info['family_name'] ) ) {
				$last_name = sanitize_text_field( $user_info['family_name'] );
			}

			return array(
				'email'            => $email,
				'username'         => $username,
				'first_name'       => $first_name,
				'last_name'        => $last_name,
				'authenticated_by' => 'oidc',
				'oidc_attributes'  => $user_info,
				'oidc_server_id'   => $oidc_server_id,
				'oidc_id_token'    => $id_token,
			);
		} catch ( \Exception $e ) {
			// Clean up session variables on exception.
			\Authorizer\Options\External\Oidc::get_instance()->maybe_unset_oidc_session_vars();

			// Log the error to error_log.
			error_log( __( 'OIDC authentication failed. Details:', 'authorizer' ) ); // phpcs:ignore
			error_log( $e->getMessage() ); // phpcs:ignore

			// Also log the error to the Simple History plugin (if it is active).
			apply_filters(
				'simple_history_log_warning',
				__( 'OIDC authentication failed. Details:', 'authorizer' ),
				array(
					'error' => $e->getMessage(),
				)
			);

			return new \WP_Error( 'oidc_error', __( '<strong>ERROR</strong>: OIDC authentication failed.', 'authorizer' ) . ' ' . esc_html( $e->getMessage() ) );
		}
	}

	/**
	 * Validate this user's credentials against Google.
	 *
	 * @param  array $auth_settings Plugin settings.
	 * @return array|WP_Error       Array containing email, authenticated_by, first_name,
	 *                              last_name, and username strings for the successfully
	 *                              authenticated user, or WP_Error() object on failure,
	 *                              or null if not attempting a google login.
	 */
	protected function custom_authenticate_google( $auth_settings ) {
		// Move on if Google auth hasn't been requested here.
		// phpcs:ignore WordPress.Security.NonceVerification
		if ( empty( $_GET['external'] ) || 'google' !== $_GET['external'] ) {
			return null;
		}

		// Get one time use token.
		session_status() === PHP_SESSION_ACTIVE || session_start();
		$token = empty( $_SESSION['token'] ) ? null : $_SESSION['token'];

		// No token, so this is not a succesful Google login.
		if ( empty( $token ) ) {
			return null;
		}

		// Fetch the Google Client ID (allow overrides from filter or constant).
		if ( defined( 'AUTHORIZER_GOOGLE_CLIENT_ID' ) ) {
			$auth_settings['google_clientid'] = \AUTHORIZER_GOOGLE_CLIENT_ID;
		}
		/**
		 * Filters the Google Client ID used by Authorizer to authenticate.
		 *
		 * @since 3.9.0
		 *
		 * @param string $google_client_id  The stored Google Client ID.
		 */
		$auth_settings['google_clientid'] = apply_filters( 'authorizer_google_client_id', $auth_settings['google_clientid'] );

		// Fetch the Google Client Secret (allow overrides from filter or constant).
		if ( defined( 'AUTHORIZER_GOOGLE_CLIENT_SECRET' ) ) {
			$auth_settings['google_clientsecret'] = \AUTHORIZER_GOOGLE_CLIENT_SECRET;
		}
		/**
		 * Filters the Google Client Secret used by Authorizer to authenticate.
		 *
		 * @since 3.6.1
		 *
		 * @param string $google_client_secret  The stored Google Client Secret.
		 */
		$auth_settings['google_clientsecret'] = apply_filters( 'authorizer_google_client_secret', $auth_settings['google_clientsecret'] );

		// Build the Google Client.
		$client = new \Google_Client();
		$client->setApplicationName( 'WordPress' );
		$client->setClientId( trim( $auth_settings['google_clientid'] ) );
		$client->setClientSecret( trim( $auth_settings['google_clientsecret'] ) );
		$client->setRedirectUri( 'postmessage' );

		/**
		 * If the hosted domain parameter is set, restrict logins to that domain
		 * (only available in google-api-php-client v2 or higher).
		 */
		if (
			array_key_exists( 'google_hosteddomain', $auth_settings ) &&
			strlen( $auth_settings['google_hosteddomain'] ) > 0 &&
			$client::LIBVER >= '2.0.0'
		) {
			$google_hosteddomains = explode( "\n", str_replace( "\r", '', $auth_settings['google_hosteddomain'] ) );
			$google_hosteddomain  = trim( $google_hosteddomains[0] );
			$client->setHostedDomain( $google_hosteddomain );
		}

		// Allow minor clock drift between this server's clock and Google's.
		// See: https://github.com/googleapis/google-api-php-client/issues/1630
		\Firebase\JWT\JWT::$leeway = 30;

		// Verify this is a successful Google authentication.
		try {
			$payload = $client->verifyIdToken( $token );
		} catch ( \Firebase\JWT\BeforeValidException $e ) {
			// Server clock out of sync with Google servers.
			return new \WP_Error( 'invalid_google_login', __( 'The authentication timestamp is too old, please try again.', 'authorizer' ) );
		} catch ( Google_Auth_Exception $e ) {
			// Invalid ticket, so this in not a successful Google login.
			return new \WP_Error( 'invalid_google_login', __( 'Invalid Google credentials provided.', 'authorizer' ) );
		}

		// Invalid ticket, so this in not a successful Google login.
		if ( empty( $payload['email'] ) ) {
			return new \WP_Error( 'invalid_google_login', __( 'Invalid Google credentials provided.', 'authorizer' ) );
		}

		// Get email address.
		$email = Helper::lowercase( sanitize_email( $payload['email'] ) );

		$email_domain = substr( strrchr( $email, '@' ), 1 );
		$username     = current( explode( '@', $email ) );

		/**
		 * Fail if hd param is set and the logging in user's email address doesn't
		 * match the allowed hosted domain.
		 *
		 * See: https://developers.google.com/identity/protocols/OpenIDConnect#hd-param
		 * See: https://github.com/google/google-api-php-client/blob/v1-master/src/Google/Client.php#L407-L416
		 *
		 * Note: this is a failsafe if the setHostedDomain() feature in v2 does not work above.
		 */
		if (
			array_key_exists( 'google_hosteddomain', $auth_settings ) &&
			strlen( $auth_settings['google_hosteddomain'] ) > 0
		) {
			// Allow multiple whitelisted domains.
			$google_hosteddomains = explode( "\n", str_replace( "\r", '', $auth_settings['google_hosteddomain'] ) );
			if ( ! in_array( $email_domain, $google_hosteddomains, true ) ) {
				$this->custom_logout();
				return new \WP_Error( 'invalid_google_login', __( 'Google credentials do not match the allowed hosted domain', 'authorizer' ) );
			}
		}

		return array(
			'email'             => $email,
			'username'          => $username,
			'first_name'        => '',
			'last_name'         => '',
			'authenticated_by'  => 'google',
			'google_attributes' => $payload,
		);
	}


	/**
	 * Validate this user's credentials against CAS.
	 *
	 * @param  array $auth_settings Plugin settings.
	 * @return array|WP_Error       Array containing 'email' and 'authenticated_by' strings
	 *                              for the successfully authenticated user, or WP_Error()
	 *                              object on failure, or null if not attempting a CAS login.
	 */
	protected function custom_authenticate_cas( $auth_settings ) {
		// Move on if CAS hasn't been requested here or the CAS server ID is invalid.
		if ( empty( $auth_settings['cas_num_servers'] ) ) {
			$auth_settings['cas_num_servers'] = 1;
		}

		// If this is a CAS login attempt and the id param is missing, default
		// it to 1.
		if ( ! empty( $_GET['external'] ) && 'cas' === $_GET['external'] && empty( $_GET['id'] ) ) {
			$_GET['id'] = 1;
		}

		// phpcs:ignore WordPress.Security.NonceVerification
		if ( empty( $_GET['external'] ) || 'cas' !== $_GET['external'] || empty( $_GET['id'] ) || ! in_array( intval( $_GET['id'] ), range( 1, 10 ), true ) || intval( $_GET['id'] ) > intval( $auth_settings['cas_num_servers'] ) ) {
			return null;
		}

		// Get the CAS server id (since multiple CAS servers can be configured), and
		// the relevant CAS settings for that server.
		// phpcs:ignore WordPress.Security.NonceVerification
		$cas_server_id       = intval( $_GET['id'] );
		$suffix              = $cas_server_id > 1 ? '_' . $cas_server_id : '';
		$cas_host            = $auth_settings[ 'cas_host' . $suffix ];
		$cas_port            = $auth_settings[ 'cas_port' . $suffix ];
		$cas_path            = $auth_settings[ 'cas_path' . $suffix ];
		$cas_method          = $auth_settings[ 'cas_method' . $suffix ];
		$cas_version         = $auth_settings[ 'cas_version' . $suffix ];
		$cas_attr_email      = $auth_settings[ 'cas_attr_email' . $suffix ];
		$cas_attr_first_name = $auth_settings[ 'cas_attr_first_name' . $suffix ];
		$cas_attr_last_name  = $auth_settings[ 'cas_attr_last_name' . $suffix ];

		/**
		 * Get the CAS server protocol version (default to SAML 1.1).
		 *
		 * @see: https://apereo.github.io/phpCAS/api/group__public.html#gadea9415f40b8d2afc39f140c9be83bbe
		 */
		$cas_version = Options\External\Cas::get_instance()->sanitize_cas_version( $cas_version );

		/**
		 * Get valid service URLs for the CAS client to validate against.
		 *
		 * @see: https://github.com/apereo/phpCAS/security/advisories/GHSA-8q72-6qq8-xv64
		 */
		$valid_base_urls = Options\External\Cas::get_instance()->get_valid_cas_service_urls();

		// Set the CAS client configuration.
		if ( 'PROXY' === strtoupper( $cas_method ) ) {
			\phpCAS::proxy( $cas_version, $cas_host, intval( $cas_port ), $cas_path, $valid_base_urls );
		} else {
			\phpCAS::client( $cas_version, $cas_host, intval( $cas_port ), $cas_path, $valid_base_urls );
		}

		// Allow redirects at the CAS server endpoint (e.g., allow connections
		// at an old CAS URL that redirects to a newer CAS URL).
		\phpCAS::setExtraCurlOption( CURLOPT_FOLLOWLOCATION, true );

		// Use the WordPress certificate bundle at /wp-includes/certificates/ca-bundle.crt.
		\phpCAS::setCasServerCACert( ABSPATH . WPINC . '/certificates/ca-bundle.crt' );

		// Set the CAS service URL (including the redirect URL for WordPress when it comes back from CAS).
		$cas_service_url   = site_url( '/wp-login.php?external=cas&id=' . $cas_server_id );
		$login_querystring = array();
		if ( isset( $_SERVER['QUERY_STRING'] ) ) {
			parse_str( $_SERVER['QUERY_STRING'], $login_querystring ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		}
		if ( isset( $login_querystring['redirect_to'] ) ) {
			$cas_service_url .= '&redirect_to=' . rawurlencode( $login_querystring['redirect_to'] );
		}
		\phpCAS::setFixedServiceURL( $cas_service_url );

		// Authenticate against CAS.
		try {
			// phpcs:ignore Squiz.PHP.CommentedOutCode
			// \phpCAS::setDebug( dirname( __FILE__ ) . '/../../debug.log' );
			\phpCAS::forceAuthentication();
		} catch ( \CAS_AuthenticationException $e ) {
			// CAS server threw an error in isAuthenticated(), potentially because
			// the cached ticket is outdated. Try renewing the authentication.
			error_log( __( 'CAS server returned an Authentication Exception. Details:', 'authorizer' ) ); // phpcs:ignore
			error_log( $e->getMessage() ); // phpcs:ignore

			// Also log the error to the Simple History plugin (if it is active).
			apply_filters(
				'simple_history_log_warning',
				__( 'CAS server returned an Authentication Exception. Details:', 'authorizer' ),
				array(
					'error' => $e->getMessage(),
				)
			);

			// CAS server is throwing errors on this login, so try logging the
			// user out of CAS and redirecting them to the login page.
			\phpCAS::logoutWithRedirectService( wp_login_url() );
			die();
		}

		// Get username (as specified by the CAS server).
		$username = \phpCAS::getUser();

		// Get email that successfully authenticated against the external service (CAS).
		$externally_authenticated_email = strtolower( $username );
		if ( ! filter_var( $externally_authenticated_email, FILTER_VALIDATE_EMAIL ) ) {
			// If we can't get the user's email address from a CAS attribute,
			// try to guess the domain from the CAS server hostname. This will only
			// be used if we can't discover the email address from CAS attributes.
			$domain_guess                   = preg_match( '/[^.]*\.[^.]*$/', $cas_host, $matches ) === 1 ? $matches[0] : '';
			$externally_authenticated_email = Helper::lowercase( $username ) . '@' . $domain_guess;
		}

		// Retrieve the user attributes (e.g., email address, first name, last name) from the CAS server.
		$cas_attributes = \phpCAS::getAttributes();

		// Get user email if it is specified in another field.
		if ( ! empty( $cas_attr_email ) ) {
			// If the email attribute starts with an at symbol (@), assume that the
			// email domain is manually entered there (instead of a reference to a
			// CAS attribute), and combine that with the username to create the email.
			// Otherwise, look up the CAS attribute for email.
			if ( substr( $cas_attr_email, 0, 1 ) === '@' ) {
				$externally_authenticated_email = Helper::lowercase( $username . $cas_attr_email );
			} elseif (
				// If a CAS attribute has been specified as containing the email address, use that instead.
				// Email attribute can be a string or an array of strings.
				array_key_exists( $cas_attr_email, $cas_attributes ) && (
					(
						is_array( $cas_attributes[ $cas_attr_email ] ) &&
						count( $cas_attributes[ $cas_attr_email ] ) > 0
					) || (
						is_string( $cas_attributes[ $cas_attr_email ] ) &&
						strlen( $cas_attributes[ $cas_attr_email ] ) > 0
					)
				)
			) {
				// Each of the emails in the array needs to be set to lowercase.
				if ( is_array( $cas_attributes[ $cas_attr_email ] ) ) {
					$externally_authenticated_email = array();
					foreach ( $cas_attributes[ $cas_attr_email ] as $external_email ) {
						$externally_authenticated_email[] = Helper::lowercase( $external_email );
					}
				} else {
					$externally_authenticated_email = Helper::lowercase( $cas_attributes[ $cas_attr_email ] );
				}
			}
		}

		// Get user first name (handle string or array results from CAS attribute).
		$first_name = '';
		if ( ! empty( $cas_attr_first_name ) && ! empty( $cas_attributes[ $cas_attr_first_name ] ) ) {
			if ( is_string( $cas_attributes[ $cas_attr_first_name ] ) ) {
				$first_name = $cas_attributes[ $cas_attr_first_name ];
			} elseif ( is_array( $cas_attributes[ $cas_attr_first_name ] ) ) {
				$first_name = trim( implode( ' ', $cas_attributes[ $cas_attr_first_name ] ) );
			}
		}

		// Get user last name (handle string or array results from CAS attribute).
		$last_name = '';
		if ( ! empty( $cas_attr_last_name ) && ! empty( $cas_attributes[ $cas_attr_last_name ] ) ) {
			if ( is_string( $cas_attributes[ $cas_attr_last_name ] ) ) {
				$last_name = $cas_attributes[ $cas_attr_last_name ];
			} elseif ( is_array( $cas_attributes[ $cas_attr_last_name ] ) ) {
				$last_name = trim( implode( ' ', $cas_attributes[ $cas_attr_last_name ] ) );
			}
		}

		return array(
			'email'            => $externally_authenticated_email,
			'username'         => $username,
			'first_name'       => $first_name,
			'last_name'        => $last_name,
			'authenticated_by' => 'cas',
			'cas_attributes'   => $cas_attributes,
			'cas_server_id'    => $cas_server_id,
		);
	}


	/**
	 * Validate this user's credentials against LDAP.
	 *
	 * @param  array  $auth_settings Plugin settings.
	 * @param  string $username      Attempted username from authenticate action.
	 * @param  string $password      Attempted password from authenticate action.
	 * @param  array  $debug         If provided, filled with an array of debug
	 *                               messages. Defaults to null.
	 *
	 * @return array|WP_Error        Array containing 'email' and 'authenticated_by' strings
	 *                               for the successfully authenticated user, or WP_Error()
	 *                               object on failure, or null if skipping LDAP auth and
	 *                               falling back to WP auth.
	 */
	public function custom_authenticate_ldap( $auth_settings, $username, $password, &$debug = null ) {
		// Make sure all LDAP settings are defined (user and password can be
		// overridden by constant or filter and may not exist in auth_settings).
		$defaults      = array(
			'ldap'                      => '',
			'ldap_host'                 => '',
			'ldap_port'                 => '389',
			'ldap_tls'                  => '1',
			'ldap_search_base'          => '',
			'ldap_search_filter'        => '',
			'ldap_uid'                  => 'uid',
			'ldap_attr_email'           => '',
			'ldap_user'                 => '',
			'ldap_password'             => '',
			'ldap_lostpassword_url'     => '',
			'ldap_attr_first_name'      => '',
			'ldap_attr_last_name'       => '',
			'ldap_attr_update_on_login' => '',
			'ldap_test_user'            => '',
		);
		$auth_settings = wp_parse_args( $auth_settings, $defaults );

		// Initialize debug array if a variable was passed in.
		if ( ! is_null( $debug ) ) {
			$debug = array(
				/* translators: Current time */
				sprintf( __( '[%s] Attempting to authenticate via LDAP.', 'authorizer' ), wp_date( get_option( 'time_format' ) ) ),
			);
		}

		// Get LDAP host(s), and attempt each until we have a valid connection.
		$ldap_hosts = explode( "\n", str_replace( "\r", '', trim( $auth_settings['ldap_host'] ) ) );

		// Fail silently (fall back to WordPress authentication) if no LDAP host specified.
		if ( count( $ldap_hosts ) < 1 ) {
			if ( is_array( $debug ) ) {
				$debug[] = __( 'Failed: no LDAP Host(s) specified.', 'authorizer' );
			}
			return null;
		}

		// Get LDAP search base(s).
		$search_bases = explode( "\n", str_replace( "\r", '', trim( $auth_settings['ldap_search_base'] ) ) );

		// Fail silently (fall back to WordPress authentication) if no search base specified.
		if ( count( $search_bases ) < 1 ) {
			if ( is_array( $debug ) ) {
				$debug[] = __( 'Failed: no LDAP Search Base(s) specified.', 'authorizer' );
			}
			return null;
		}

		// Get the FQDN from the first LDAP search base domain components (dc). For
		// example, ou=people,dc=example,dc=edu,dc=uk would yield user@example.edu.uk.
		$search_base_components = explode( ',', trim( $search_bases[0] ) );
		$domain                 = array();
		foreach ( $search_base_components as $search_base_component ) {
			$component = explode( '=', $search_base_component );
			if ( 2 === count( $component ) && 'dc' === $component[0] ) {
				$domain[] = $component[1];
			}
		}
		$domain = implode( '.', $domain );

		// If we can't get the logging in user's email address from an LDAP attribute,
		// just use the domain from the LDAP host. This will only be used if we
		// can't discover the email address from an LDAP attribute.
		if ( empty( $domain ) ) {
			$domain = preg_match( '/[^.]*\.[^.]*$/', $ldap_hosts[0], $matches ) === 1 ? $matches[0] : '';
		}

		// Remove @domain if it exists in the username (i.e., if user entered their
		// email) only if the "LDAP attribute containing email address" is set to
		// an @domain value, indicating no email addresses are available in LDAP,
		// and we should look up LDAP "username" if the user entered username or
		// username@domain in the login form.
		if ( str_starts_with( $auth_settings['ldap_attr_email'], '@' ) ) {
			$username = str_replace( '@' . $domain, '', $username );
		}

		// Fail silently (fall back to WordPress authentication) if both username
		// and password are empty (this will be the case when visiting wp-login.php
		// for the first time, or when clicking the Log In button without filling
		// out either field.
		if ( empty( $username ) && empty( $password ) ) {
			if ( is_array( $debug ) ) {
				$debug[] = __( 'Failed: empty username and password.', 'authorizer' );
			}
			return null;
		}

		// Fail with error message if username or password is blank.
		if ( empty( $username ) ) {
			if ( is_array( $debug ) ) {
				$debug[] = __( 'Failed: empty username.', 'authorizer' );
			}
			return new \WP_Error( 'empty_username', __( 'You must provide a username or email.', 'authorizer' ) );
		}
		if ( empty( $password ) ) {
			if ( is_array( $debug ) ) {
				$debug[] = __( 'Failed: empty password.', 'authorizer' );
			}
			return new \WP_Error( 'empty_password', __( 'You must provide a password.', 'authorizer' ) );
		}

		// If php5-ldap extension isn't installed on server, fall back to WP auth.
		if ( ! function_exists( 'ldap_connect' ) ) {
			if ( is_array( $debug ) ) {
				$debug[] = __( 'Failed: php-ldap extension not installed.', 'authorizer' );
			}
			return null;
		}

		// Authenticate against LDAP using options provided in plugin settings.
		$result       = false;
		$ldap_user_dn = '';
		$first_name   = '';
		$last_name    = '';
		$email        = '';

		// Attempt each LDAP host until we have a valid connection.
		$ldap_valid = false;
		foreach ( $ldap_hosts as $ldap_host ) {
			// Construct LDAP connection parameters. In PHP < 8.3, ldap_connect()
			// takes either a hostname or a full LDAP URI as its first parameter
			// (works with OpenLDAP 2.x.x or later). If it's an LDAP URI, the second
			// parameter, $port, is ignored, and port must be specified in the full
			// URI. An LDAP URI is of the form ldap://hostname:port or
			// ldaps://hostname:port.
			// In PHP 8.3, ldap_connect() only takes a single param (the signature
			// with 2 params is deprecated). We thus convert all LDAP hosts to a full
			// LDAP URI, defaulting to ldap:// if the full URI isn't provided.
			$ldap_port   = intval( $auth_settings['ldap_port'] );
			$parsed_host = wp_parse_url( $ldap_host );

			// Fail if invalid host is specified.
			if ( false === $parsed_host ) {
				if ( is_array( $debug ) ) {
					/* translators: LDAP Host */
					$debug[] = sprintf( __( 'Warning: could not parse host %s with wp_parse_url().', 'authorizer' ), $ldap_host );
				}
				continue;
			}

			// If a scheme is in the LDAP host, use full LDAP URI instead of just hostname.
			if ( array_key_exists( 'scheme', $parsed_host ) ) {
				// If the port isn't in the LDAP URI, use the one in the LDAP port field.
				if ( ! array_key_exists( 'port', $parsed_host ) ) {
					$parsed_host['port'] = $ldap_port;
				}
				$ldap_host = Helper::build_url( $parsed_host );
			} else {
				// Construct the LDAP URI from the provided host and port.
				$ldap_host = 'ldap://' . $ldap_host . ':' . $ldap_port;
			}

			// Create LDAP connection.
			$ldap = ldap_connect( $ldap_host );
			ldap_set_option( $ldap, LDAP_OPT_PROTOCOL_VERSION, 3 );
			ldap_set_option( $ldap, LDAP_OPT_REFERRALS, 0 );

			// Fail if we don't have a plausible LDAP URI.
			if ( false === $ldap ) {
				if ( is_array( $debug ) ) {
					/* translators: LDAP Host */
					$debug[] = sprintf( __( 'Warning: syntax check failed on host %s in ldap_connect().', 'authorizer' ), $ldap_host );
				}
				continue;
			}

			// Attempt to start TLS if that setting is checked and we're not using ldaps protocol.
			if ( 1 === intval( $auth_settings['ldap_tls'] ) && false === strpos( $ldap_host, 'ldaps://' ) ) {
				// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( ! @ldap_start_tls( $ldap ) ) {
					if ( is_array( $debug ) ) {
						/* translators: LDAP Host */
						$debug[] = sprintf( __( 'Warning: unable to start TLS on host %s:', 'authorizer' ), $ldap_host );
						$debug[] = ldap_error( $ldap );
					}
					continue;
				}
			}

			// Allow overrides of the LDAP user from filter or constant.
			if ( defined( 'AUTHORIZER_LDAP_USER' ) ) {
				$auth_settings['ldap_user'] = \AUTHORIZER_LDAP_USER;
			}
			/**
			 * Filters the LDAP user used by Authorizer to authenticate.
			 *
			 * @since 3.6.2
			 *
			 * @param string $ldap_user  The stored Oauth2 Client Secret.
			 */
			$auth_settings['ldap_user'] = apply_filters( 'authorizer_ldap_user', $auth_settings['ldap_user'] );

			// Allow overrides of the LDAP password from filter or constant.
			if ( defined( 'AUTHORIZER_LDAP_PASSWORD' ) ) {
				$auth_settings['ldap_password'] = \AUTHORIZER_LDAP_PASSWORD;
			}
			/**
			 * Filters the LDAP password used by Authorizer to authenticate.
			 *
			 * @since 3.6.2
			 *
			 * @param string $ldap_password  The stored Oauth2 Client Secret.
			 */
			$auth_settings['ldap_password'] = apply_filters( 'authorizer_ldap_password', $auth_settings['ldap_password'] );

			// Set bind credentials; attempt an anonymous bind if not provided.
			$bind_rdn      = null;
			$bind_password = null;
			if ( strlen( $auth_settings['ldap_user'] ) > 0 ) {
				$bind_rdn      = $auth_settings['ldap_user'];
				$bind_password = $auth_settings['ldap_password'];

				// Decrypt LDAP password if coming from wp_options database (not needed
				// if it was provided via constant or filter).
				if ( ! defined( 'AUTHORIZER_LDAP_PASSWORD' ) && ! has_filter( 'authorizer_ldap_password' ) ) {
					$bind_password = Helper::decrypt( $bind_password );
				}

				// If the bind user contains the [username] wildcard, replace it with
				// the username and password of the user logging in.
				if ( false !== strpos( $bind_rdn, '[username]' ) ) {
					$bind_rdn      = str_replace( '[username]', $username, $bind_rdn );
					$bind_password = $password;

					if ( is_array( $debug ) ) {
						/* translators: LDAP User DN */
						$debug[] = sprintf( __( 'Performing bind as user logging in: %s.', 'authorizer' ), $bind_rdn );
					}
				}
			}

			// Attempt LDAP bind.
			$result = @ldap_bind( $ldap, $bind_rdn, stripslashes( $bind_password ) ); // phpcs:ignore
			if ( ! $result ) {
				if ( is_array( $debug ) ) {
					/* translators: LDAP Host */
					$debug[] = sprintf( __( 'Warning: unable to bind on host %1$s using directory user:', 'authorizer' ), $ldap_host );
					$debug[] = ldap_error( $ldap );
				}

				// We failed either an anonymous bind or a bind with a service account,
				// so try to bind with the logging in user's credentials before failing.
				// Note: multiple search bases can be provided, so iterate through them
				// trying to bind as the user logging in.
				foreach ( $search_bases as $search_base ) {
					$bind_user_dn = $auth_settings['ldap_uid'] . '=' . $username . ',' . $search_base;
					$result = @ldap_bind( $ldap, $bind_user_dn, stripslashes( $password ) ); // phpcs:ignore
					if ( $result ) {
						if ( is_array( $debug ) ) {
							/* translators: LDAP User DN */
							$debug[] = sprintf( __( 'Successful bind using LDAP user DN %s instead of directory user.', 'authorizer' ), $bind_user_dn );
						}

						break;
					}
				}

				if ( ! $result ) {
					if ( is_array( $debug ) ) {
						/* translators: LDAP User */
						$debug[] = sprintf( __( 'Failed: password incorrect for LDAP user %s.', 'authorizer' ), $username );
						$debug[] = ldap_error( $ldap );
					}

					// Can't connect to LDAP, so fall back to WordPress authentication.
					continue;
				}
			}

			// If we've reached this, we have a valid ldap connection and bind.
			$ldap_valid = true;
			if ( is_array( $debug ) ) {
				/* translators: LDAP Host */
				$debug[] = sprintf( __( 'Connected to LDAP host %s.', 'authorizer' ), $ldap_host );
			}
			break;
		}

		// Move to next authentication method if we don't have a valid LDAP connection.
		if ( ! $ldap_valid ) {
			if ( is_array( $debug ) ) {
				$debug[] = __( 'Failed: unable to connect to any LDAP host.', 'authorizer' );
			}
			return null;
		}

		// Look up the bind DN (and first/last name) of the user trying to
		// log in by performing an LDAP search for the login username in
		// the field specified in the LDAP settings. This setup is common.
		$ldap_attributes_to_retrieve = array( 'dn' );
		if ( array_key_exists( 'ldap_attr_first_name', $auth_settings ) && strlen( $auth_settings['ldap_attr_first_name'] ) > 0 ) {
			array_push( $ldap_attributes_to_retrieve, $auth_settings['ldap_attr_first_name'] );
		}
		if ( array_key_exists( 'ldap_attr_last_name', $auth_settings ) && strlen( $auth_settings['ldap_attr_last_name'] ) > 0 ) {
			array_push( $ldap_attributes_to_retrieve, $auth_settings['ldap_attr_last_name'] );
		}
		if ( array_key_exists( 'ldap_attr_email', $auth_settings ) && strlen( $auth_settings['ldap_attr_email'] ) > 0 && substr( $auth_settings['ldap_attr_email'], 0, 1 ) !== '@' ) {
			array_push( $ldap_attributes_to_retrieve, Helper::lowercase( $auth_settings['ldap_attr_email'] ) );
		}

		/**
		 * Specify additional LDAP user attributes to retrieve during authentication.
		 * May be used by plugins in `authorizer_user_register`.
		 *
		 * @param array $attributes LDAP attributes to retrieve in addition to first name, last name and email.
		 */
		$additional_ldap_attributes_to_retrieve = apply_filters( 'authorizer_additional_ldap_attributes_to_retrieve', array() );
		$ldap_attributes_to_retrieve            = array_merge( $ldap_attributes_to_retrieve, $additional_ldap_attributes_to_retrieve );

		// Create default LDAP search filter. If LDAP email attribute is provided,
		// use (|(uid=$username)(mail=$username)) instead (so logins with either a
		// username or an email address will work). Otherwise use (uid=$username).
		if ( array_key_exists( 'ldap_attr_email', $auth_settings ) && strlen( $auth_settings['ldap_attr_email'] ) > 0 && substr( $auth_settings['ldap_attr_email'], 0, 1 ) !== '@' ) {
			$search_filter =
				'(|' .
					'(' . $auth_settings['ldap_uid'] . '=' . $username . ')' .
					'(' . $auth_settings['ldap_attr_email'] . '=' . $username . ')' .
				')';
		} else {
			$search_filter = '(' . $auth_settings['ldap_uid'] . '=' . $username . ')';
		}

		// Merge LDAP search filter from plugin settings if it exists.
		$ldap_search_filter = trim( $auth_settings['ldap_search_filter'] );
		if ( ! empty( $ldap_search_filter ) ) {
			$search_filter = '(&' . $search_filter . $ldap_search_filter . ')';
		}

		/**
		 * Filter LDAP search filter.
		 *
		 * Allows for custom LDAP authentication rules (e.g., restricting login
		 * access to users in multiple groups, or having certain attributes).
		 *
		 * @param string $search_filter The filter to pass to ldap_search().
		 * @param string $ldap_uid      The attribute to compare username against (from Authorizer Settings).
		 * @param string $username      The username attempting to log in.
		 */
		$search_filter = apply_filters( 'authorizer_ldap_search_filter', $search_filter, $auth_settings['ldap_uid'], $username );

		if ( is_array( $debug ) ) {
			/* translators: LDAP search filter */
			$debug[] = sprintf( __( 'Using LDAP search filter: %s', 'authorizer' ), $search_filter );
		}

		// Multiple search bases can be provided, so iterate through them until a match is found.
		foreach ( $search_bases as $search_base ) {
			$ldap_search  = @ldap_search( // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				$ldap,
				$search_base,
				$search_filter,
				$ldap_attributes_to_retrieve
			);
			$ldap_entries = empty( $ldap_search ) ? array( 'count' => 0 ) : ldap_get_entries( $ldap, $ldap_search );
			if ( $ldap_entries['count'] > 0 ) {
				if ( is_array( $debug ) ) {
					/* translators: 1: LDAP user 2: LDAP search base */
					$debug[] = sprintf( __( 'Found user %1$s in search base: %2$s', 'authorizer' ), $username, $search_base );
				}
				break;
			} elseif ( is_array( $debug ) ) {
				/* translators: 1: LDAP user 2: LDAP search base */
				$debug[] = sprintf( __( 'Failed to find user %1$s in %2$s. Trying next search base.', 'authorizer' ), $username, $search_base );
			}
		}

		// If we didn't find any users in ldap, fall back to WordPress authentication.
		if ( $ldap_entries['count'] < 1 ) {
			if ( is_array( $debug ) ) {
				/* translators: LDAP User */
				$debug[] = sprintf( __( 'Failed: no LDAP user %s found.', 'authorizer' ), $username );
			}
			return null;
		}

		// Get the bind dn and first/last names; if there are multiple results returned, just get the last one.
		for ( $i = 0; $i < $ldap_entries['count']; $i++ ) {
			$ldap_user_dn = $ldap_entries[ $i ]['dn'];

			// Get user first name and last name.
			$ldap_attr_first_name = array_key_exists( 'ldap_attr_first_name', $auth_settings ) ? Helper::lowercase( $auth_settings['ldap_attr_first_name'] ) : '';
			if ( strlen( $ldap_attr_first_name ) > 0 && array_key_exists( $ldap_attr_first_name, $ldap_entries[ $i ] ) && $ldap_entries[ $i ][ $ldap_attr_first_name ]['count'] > 0 && strlen( $ldap_entries[ $i ][ $ldap_attr_first_name ][0] ) > 0 ) {
				$first_name = $ldap_entries[ $i ][ $ldap_attr_first_name ][0];
			}
			$ldap_attr_last_name = array_key_exists( 'ldap_attr_last_name', $auth_settings ) ? Helper::lowercase( $auth_settings['ldap_attr_last_name'] ) : '';
			if ( strlen( $ldap_attr_last_name ) > 0 && array_key_exists( $ldap_attr_last_name, $ldap_entries[ $i ] ) && $ldap_entries[ $i ][ $ldap_attr_last_name ]['count'] > 0 && strlen( $ldap_entries[ $i ][ $ldap_attr_last_name ][0] ) > 0 ) {
				$last_name = $ldap_entries[ $i ][ $ldap_attr_last_name ][0];
			}
			// Get user email if it is specified in another field.
			$ldap_attr_email = array_key_exists( 'ldap_attr_email', $auth_settings ) ? Helper::lowercase( $auth_settings['ldap_attr_email'] ) : '';
			if ( strlen( $ldap_attr_email ) > 0 ) {
				// If the email attribute starts with an at symbol (@), assume that the
				// email domain is manually entered there (instead of a reference to an
				// LDAP attribute), and combine that with the username to create the email.
				// Otherwise, look up the LDAP attribute for email.
				if ( substr( $ldap_attr_email, 0, 1 ) === '@' ) {
					$email = Helper::lowercase( $username . $ldap_attr_email );
				} elseif ( array_key_exists( $ldap_attr_email, $ldap_entries[ $i ] ) && $ldap_entries[ $i ][ $ldap_attr_email ]['count'] > 0 && strlen( $ldap_entries[ $i ][ $ldap_attr_email ][0] ) > 0 ) {
					$email = Helper::lowercase( $ldap_entries[ $i ][ $ldap_attr_email ][0] );
				}
			}
		}

		$result = @ldap_bind( $ldap, $ldap_user_dn, stripslashes( $password ) ); // phpcs:ignore
		if ( ! $result ) {
			if ( is_array( $debug ) ) {
				/* translators: LDAP User */
				$debug[] = sprintf( __( 'Failed: password incorrect for LDAP user %s.', 'authorizer' ), $username );
			}
			// We have a real ldap user, but an invalid password. Pass
			// through to wp authentication after failing LDAP (since
			// this could be a local account that happens to be the
			// same name as an LDAP user).
			return null;
		}

		// User successfully authenticated against LDAP, so set the relevant variables.
		$externally_authenticated_email = Helper::lowercase( $username . '@' . $domain );

		// If an LDAP attribute has been specified as containing the email address, use that instead.
		if ( strlen( $email ) > 0 ) {
			$externally_authenticated_email = Helper::lowercase( $email );
		}

		if ( is_array( $debug ) ) {
			/* translators: 1: Current time 2: LDAP User 3: LDAP user email */
			$debug[] = sprintf( __( '[%1$s] Successfully authenticated user %2$s (%3$s) via LDAP.', 'authorizer' ), wp_date( get_option( 'time_format' ) ), $username, $externally_authenticated_email );
		}

		return array(
			'email'            => $externally_authenticated_email,
			'username'         => $username,
			'first_name'       => $first_name,
			'last_name'        => $last_name,
			'authenticated_by' => 'ldap',
			'ldap_attributes'  => $ldap_entries,
		);
	}


	/**
	 * Fetch the logging out user's external service (so we can log out of it
	 * below in the wp_logout hook).
	 *
	 * Action: clear_auth_cookie
	 *
	 * @return void
	 */
	public function pre_logout() {
		self::$authenticated_by = get_user_meta( get_current_user_id(), 'authenticated_by', true );

		// If we didn't find an authenticated method, check $_REQUEST (if this is a
		// pending user facing the "no access" message, their logout link will
		// include "external=?" since they don't have a WP_User to attach the
		// "authenticated_by" usermeta to).
		if ( empty( self::$authenticated_by ) && ! empty( $_REQUEST['external'] ) ) {
			self::$authenticated_by = $_REQUEST['external'];
		}
	}

	/**
	 * Log out of the attached external service.
	 *
	 * Action: wp_logout
	 *
	 * @param int $user_id ID of the user that was logged out.
	 *
	 * @return void
	 */
	public function custom_logout( $user_id = 0 ) {
		// Grab plugin settings.
		$options       = Options::get_instance();
		$auth_settings = $options->get_all( Helper::SINGLE_CONTEXT, 'allow override' );

		// Reset option containing old error messages.
		delete_option( 'auth_settings_advanced_login_error' );

		// If logged in to CAS, Log out of CAS.
		if ( 'cas' === self::$authenticated_by && '1' === $auth_settings['cas'] ) {
			if ( empty( $GLOBALS['PHPCAS_CLIENT'] ) || empty( $_SESSION['phpCAS'] ) ) {

				/**
				 * Get the CAS server protocol version (default to SAML 1.1).
				 *
				 * @see: https://apereo.github.io/phpCAS/api/group__public.html#gadea9415f40b8d2afc39f140c9be83bbe
				 */
				$cas_version = Options\External\Cas::get_instance()->sanitize_cas_version( $auth_settings['cas_version'] );

				/**
				 * Get valid service URLs for the CAS client to validate against.
				 *
				 * @see: https://github.com/apereo/phpCAS/security/advisories/GHSA-8q72-6qq8-xv64
				 */
				$valid_base_urls = Options\External\Cas::get_instance()->get_valid_cas_service_urls();

				// Set the CAS client configuration if it hasn't been set already.
				if ( 'PROXY' === strtoupper( $auth_settings['cas_method'] ) ) {
					\phpCAS::proxy( $cas_version, $auth_settings['cas_host'], intval( $auth_settings['cas_port'] ), $auth_settings['cas_path'], $valid_base_urls );
				} else {
					\phpCAS::client( $cas_version, $auth_settings['cas_host'], intval( $auth_settings['cas_port'] ), $auth_settings['cas_path'], $valid_base_urls );
				}
				// Allow redirects at the CAS server endpoint (e.g., allow connections
				// at an old CAS URL that redirects to a newer CAS URL).
				\phpCAS::setExtraCurlOption( CURLOPT_FOLLOWLOCATION, true );
				// Restrict logout request origin to the CAS server only (prevent DDOS).
				\phpCAS::handleLogoutRequests( true, array( $auth_settings['cas_host'] ) );
			}
			if ( \phpCAS::isAuthenticated() || \phpCAS::isInitialized() ) {
				// Redirect to home page, or specified page if it's been provided.
				$redirect_to = site_url( '/' );
				if ( ! empty( $_REQUEST['redirect_to'] ) && isset( $_REQUEST['_wpnonce'] ) && wp_verify_nonce( sanitize_key( $_REQUEST['_wpnonce'] ), 'log-out' ) ) {
					$redirect_to = esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) );
				}

				\phpCAS::logoutWithRedirectService( $redirect_to );
			}
		}

		// If session token set, log out of Google.
		if ( PHP_SESSION_ACTIVE !== session_status() ) {
			session_start();
		}
		if ( 'google' === self::$authenticated_by && ! empty( $_SESSION['token'] ) ) {
			$token = $_SESSION['token'];

			// Fetch the Google Client ID (allow overrides from filter or constant).
			if ( defined( 'AUTHORIZER_GOOGLE_CLIENT_ID' ) ) {
				$auth_settings['google_clientid'] = \AUTHORIZER_GOOGLE_CLIENT_ID;
			}
			/**
			 * Filters the Google Client ID used by Authorizer to authenticate.
			 *
			 * @since 3.9.0
			 *
			 * @param string $google_client_id  The stored Google Client ID.
			 */
			$auth_settings['google_clientid'] = apply_filters( 'authorizer_google_client_id', $auth_settings['google_clientid'] );

			// Fetch the Google Client Secret (allow overrides from filter or constant).
			if ( defined( 'AUTHORIZER_GOOGLE_CLIENT_SECRET' ) ) {
				$auth_settings['google_clientsecret'] = \AUTHORIZER_GOOGLE_CLIENT_SECRET;
			}
			/**
			 * Filters the Google Client Secret used by Authorizer to authenticate.
			 *
			 * @since 3.6.1
			 *
			 * @param string $google_client_secret  The stored Google Client Secret.
			 */
			$auth_settings['google_clientsecret'] = apply_filters( 'authorizer_google_client_secret', $auth_settings['google_clientsecret'] );

			// Build the Google Client.
			$client = new \Google_Client();
			$client->setApplicationName( 'WordPress' );
			$client->setClientId( trim( $auth_settings['google_clientid'] ) );
			$client->setClientSecret( trim( $auth_settings['google_clientsecret'] ) );
			$client->setRedirectUri( 'postmessage' );

			// Revoke the token.
			$client->revokeToken( $token );

			// Remove the credentials from the user's session.
			unset( $_SESSION['token'] );
		}

		// If logged in via OIDC, perform RP-initiated logout if supported.
		if ( 'oidc' === self::$authenticated_by && '1' === $auth_settings['oidc'] ) {
			$id_token_hint  = get_user_meta( $user_id, 'oidc_id_token', true );
			$oidc_server_id = get_user_meta( $user_id, 'oidc_server_id', true );
			if ( empty( $oidc_server_id ) ) {
				$oidc_server_id = 1;
			}

			// Get issuer and credentials for the server that was used.
			$suffix             = $oidc_server_id > 1 ? '_' . $oidc_server_id : '';
			$oidc_issuer        = $auth_settings[ 'oidc_issuer' . $suffix ] ?? '';
			$oidc_client_id     = $auth_settings[ 'oidc_client_id' . $suffix ] ?? '';
			$oidc_client_secret = $auth_settings[ 'oidc_client_secret' . $suffix ] ?? '';

			// Fetch the OIDC Client ID (allow overrides from filter or constant).
			// Note: constant/filter overrides are only supported for a single OIDC server.
			if ( 1 === $oidc_server_id && defined( 'AUTHORIZER_OIDC_CLIENT_ID' ) ) {
				$oidc_client_id = \AUTHORIZER_OIDC_CLIENT_ID;
			}
			/**
			 * Filters the OIDC Client ID used by Authorizer to authenticate.
			 *
			 * @since 3.11.0
			 *
			 * @param string $oidc_client_id  The stored OIDC Client ID.
			 */
			if ( 1 === $oidc_server_id ) {
				$oidc_client_id = apply_filters( 'authorizer_oidc_client_id', $oidc_client_id );
			}

			// Fetch the OIDC Client Secret (allow overrides from filter or constant).
			// Note: constant/filter overrides are only supported for a single OIDC server.
			if ( 1 === $oidc_server_id && defined( 'AUTHORIZER_OIDC_CLIENT_SECRET' ) ) {
				$oidc_client_secret = \AUTHORIZER_OIDC_CLIENT_SECRET;
			}
			/**
			 * Filters the OIDC Client Secret used by Authorizer to authenticate.
			 *
			 * @since 3.11.0
			 *
			 * @param string $oidc_client_secret  The stored OIDC Client Secret.
			 */
			if ( 1 === $oidc_server_id ) {
				$oidc_client_secret = apply_filters( 'authorizer_oidc_client_secret', $oidc_client_secret );
			}

			if ( ! empty( $oidc_issuer ) && ! empty( $oidc_client_id ) && ! empty( $oidc_client_secret ) ) {
				try {
					// Initialize OIDC client (library handles discovery automatically).
					$oidc = new \Jumbojett\OpenIDConnectClient(
						$oidc_issuer,
						$oidc_client_id,
						$oidc_client_secret
					);

					// Determine redirect URL.
					$redirect_to = site_url( '/' );
					if ( ! empty( $_REQUEST['redirect_to'] ) && isset( $_REQUEST['_wpnonce'] ) && wp_verify_nonce( sanitize_key( $_REQUEST['_wpnonce'] ), 'log-out' ) ) {
						$redirect_to = esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) );
					}

					// Set session flag to prevent auto-login after logout redirect (only if auto-login is enabled).
					// This survives the external redirect through the IDP and works regardless
					// of where the IDP redirects back to (wp-login.php, wp-admin, /, etc.).
					// Only needed if auto-login is enabled; if disabled, there's no auto-login to prevent.
					if ( ! empty( $auth_settings['oidc_auto_login'] ) && in_array( intval( $auth_settings['oidc_auto_login'] ), range( 1, 20 ), true ) ) {
						if ( PHP_SESSION_ACTIVE !== session_status() ) {
							session_start();
						}
						$_SESSION['oidc_logged_out'] = true;
					}

					// Clean up user meta before redirect (library's signOut() will exit).
					\Authorizer\Options\External\Oidc::get_instance()->delete_oidc_user_meta( $user_id );

					// Use library's signOut() method (handles discovery, URL building, and redirect).
					// Pass empty string if no ID token (library will still include it in params).
					$oidc->signOut( $id_token_hint ?? '', $redirect_to );
					// signOut() calls exit, so this line should never be reached.
				} catch ( \Jumbojett\OpenIDConnectClientException $e ) {
					// Provider doesn't support RP-initiated logout (no end_session_endpoint) or other error.
					// Clean up and continue with normal WordPress logout.
					\Authorizer\Options\External\Oidc::get_instance()->delete_oidc_user_meta( $user_id );
				} catch ( \Exception $e ) {
					// Fallback to local logout if RP-initiated logout fails.
					// Clean up and continue with normal WordPress logout.
					\Authorizer\Options\External\Oidc::get_instance()->delete_oidc_user_meta( $user_id );
				}
			} else {
				// No OIDC issuer/credentials configured - clean up and continue with normal WordPress logout.
				\Authorizer\Options\External\Oidc::get_instance()->delete_oidc_user_meta( $user_id );
			}
		}
	}

	/**
	 * When an OAuth2 Azure user authenticates for the first time, their email
	 * address is sent a verification email to confirm ownership (since Microsoft
	 * does not guarantee email validity. This function handles the magic link
	 * sent in that email and associates the user's object ID (oid) from Azure
	 * with their WordPress account (via user meta).
	 *
	 * @see https://www.microsoft.com/en-us/msrc/blog/2023/06/potential-risk-of-privilege-escalation-in-azure-ad-applications
	 * @see https://learn.microsoft.com/en-us/answers/questions/812672/microsoft-openid-connect-getting-verified-email#answer-1251027
	 *
	 * @url wp-admin/admin-post.php?action=authorizer_oauth2_azure_verify_email
	 * @action admin_post_nopriv_authorizer_oauth2_azure_verify_email
	 *
	 * param $_REQUEST['action'] The name of this admin post action.
	 * param $_REQUEST['tid']    The tenant ID of the Azure server.
	 * param $_REQUEST['oid']    The object ID of the Azure user.
	 * param $_REQUEST['server'] The OAuth2 config ID for this Azure server.
	 * param $_REQUEST['email']  The email of the Azure user.
	 * param $_REQUEST['token']  The token to verify against the transient set during login.
	 * param $_REQUEST['nonce']  Security nonce.
	 *
	 * @return void
	 */
	public function oauth2_azure_verify_email() {
		// Ensure params are set.
		$tid    = sanitize_key( wp_unslash( $_REQUEST['tid'] ?? '' ) );
		$oid    = sanitize_key( wp_unslash( $_REQUEST['oid'] ?? '' ) );
		$server = absint( wp_unslash( $_REQUEST['server'] ?? '' ) );
		$email  = sanitize_email( wp_unslash( $_REQUEST['email'] ?? '' ) );
		$token  = sanitize_key( wp_unslash( $_REQUEST['token'] ?? '' ) );
		$nonce  = sanitize_key( wp_unslash( $_REQUEST['nonce'] ?? '' ) );
		if (
			empty( $_REQUEST['tid'] ) ||
			empty( $_REQUEST['oid'] ) ||
			empty( $_REQUEST['server'] ) ||
			empty( $_REQUEST['email'] ) ||
			empty( $_REQUEST['token'] ) ||
			empty( $_REQUEST['nonce'] )
		) {
			die();
		}

		// If user is logged in, log them out first before continuing below (else
		// the nonce won't match because nonce's are unique per user, and the nonce
		// was set for the "anonymous" user).
		if ( is_user_logged_in() ) {
			wp_logout();
			unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		}

		// Verify nonce.
		if ( ! wp_verify_nonce( $nonce, 'authorizer_oauth2_azure_verify_email_nonce_oid_' . $oid ) ) {
			wp_nonce_ays( 'authorizer_oauth2_azure_verify_email_nonce' );
			die();
		}

		// Validate email and token.
		$username_email_token = get_transient( 'authorizer_oauth2_azure_oid_' . $oid . '_tid_' . $tid . '_' . $server );
		if ( empty( $username_email_token ) ) {
			die();
		}
		$username_email_token = explode( ' , ', $username_email_token );
		if ( 3 !== count( $username_email_token ) ) {
			die();
		}
		if ( $email !== $username_email_token[1] || $token !== $username_email_token[2] ) {
			die();
		}

		// We now have a verified email from a valid OAuth2 Azure login, so we can
		// save the user's Azure object ID to a transient. This will be copied to
		// user meta later (when they return to the authentication flow after this).
		set_transient( 'authorizer_oauth2_azure_oid_for_' . $email, $oid, DAY_IN_SECONDS );
		set_transient( 'authorizer_oauth2_azure_tid_for_' . $email, $tid, DAY_IN_SECONDS );

		// Redirect back to OAuth2 Azure authentication flow to complete the login.
		$querystring = array( 'external' => 'oauth2' );
		if ( $server > 1 ) {
			$querystring['id'] = $server;
		}
		$url = add_query_arg( $querystring, wp_login_url( home_url() ) );
		wp_safe_redirect( $url );
	}

	/**
	 * When an OAuth2 (generic) user authenticates for the first time, if "require
	 * verified email address" is not enabled, and "skip email verification" is
	 * not enabled, then their email address is sent a verification email to
	 * confirm ownership. This function handles the magic link sent in that email
	 * and associates the user's subject (sub) and authorization URL (url) claims
	 * with their WordPress account (via user meta).
	 *
	 * @url wp-admin/admin-post.php?action=authorizer_oauth2_generic_verify_email
	 * @action admin_post_nopriv_authorizer_oauth2_generic_verify_email
	 *
	 * param $_REQUEST['action'] The name of this admin post action.
	 * param $_REQUEST['url']    The authorization URL of the server.
	 * param $_REQUEST['sub']    The subject claim of the user.
	 * param $_REQUEST['server'] The OAuth2 config ID for this server.
	 * param $_REQUEST['email']  The email of the user.
	 * param $_REQUEST['token']  The token to verify against the transient set during login.
	 * param $_REQUEST['nonce']  Security nonce.
	 *
	 * @return void
	 */
	public function oauth2_generic_verify_email() {
		// Ensure params are set.
		$url    = sanitize_url( wp_unslash( $_REQUEST['url'] ?? '' ) );
		$sub    = sanitize_key( wp_unslash( $_REQUEST['sub'] ?? '' ) );
		$server = absint( wp_unslash( $_REQUEST['server'] ?? '' ) );
		$email  = sanitize_email( wp_unslash( $_REQUEST['email'] ?? '' ) );
		$token  = sanitize_key( wp_unslash( $_REQUEST['token'] ?? '' ) );
		$nonce  = sanitize_key( wp_unslash( $_REQUEST['nonce'] ?? '' ) );
		if (
			empty( $_REQUEST['url'] ) ||
			empty( $_REQUEST['sub'] ) ||
			empty( $_REQUEST['server'] ) ||
			empty( $_REQUEST['email'] ) ||
			empty( $_REQUEST['token'] ) ||
			empty( $_REQUEST['nonce'] )
		) {
			die();
		}

		// If user is logged in, log them out first before continuing below (else
		// the nonce won't match because nonce's are unique per user, and the nonce
		// was set for the "anonymous" user).
		if ( is_user_logged_in() ) {
			wp_logout();
			unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		}

		// Verify nonce.
		if ( ! wp_verify_nonce( $nonce, 'authorizer_oauth2_generic_verify_email_nonce_sub_' . $sub ) ) {
			wp_nonce_ays( 'authorizer_oauth2_generic_verify_email_nonce' );
			die();
		}

		// Validate email and token.
		$username_email_token = get_transient( 'authorizer_oauth2_generic_sub_' . $sub . '_url_' . substr( $url, 0, 98 ) . '_' . $server );
		if ( empty( $username_email_token ) ) {
			die();
		}
		$username_email_token = explode( ' , ', $username_email_token );
		if ( 3 !== count( $username_email_token ) ) {
			die();
		}
		if ( $email !== $username_email_token[1] || $token !== $username_email_token[2] ) {
			die();
		}

		// We now have a verified email from a valid OAuth2 (generic) login, so we
		// can save the user's url+sub to a transient. This will be copied to user
		// meta later (when they return to the authentication flow after this).
		set_transient( 'authorizer_oauth2_generic_sub_for_' . $email, $sub, DAY_IN_SECONDS );
		set_transient( 'authorizer_oauth2_generic_url_for_' . $email, $url, DAY_IN_SECONDS );

		// Redirect back to OAuth2 (generic) authentication flow to complete the login.
		$querystring = array( 'external' => 'oauth2' );
		if ( $server > 1 ) {
			$querystring['id'] = $server;
		}
		$url = add_query_arg( $querystring, wp_login_url( home_url() ) );
		wp_safe_redirect( $url );
	}

	/**
	 * When an OIDC user authenticates for the first time, if "require verified
	 * email address" is not enabled, and "skip email verification" is not
	 * enabled, then their email address is sent a verification email to confirm
	 * ownership. This function handles the magic link sent in that email and
	 * associates the user's subject (sub) and issuer (iss) claims with their
	 * WordPress account (via user meta).
	 *
	 * @url wp-admin/admin-post.php?action=authorizer_oidc_verify_email
	 * @action admin_post_nopriv_authorizer_oidc_verify_email
	 *
	 * param $_REQUEST['action'] The name of this admin post action.
	 * param $_REQUEST['iss']    The issuer claim of the server.
	 * param $_REQUEST['sub']    The subject claim of the user.
	 * param $_REQUEST['server'] The OIDC config ID for this server.
	 * param $_REQUEST['email']  The email of the user.
	 * param $_REQUEST['token']  The token to verify against the transient set during login.
	 * param $_REQUEST['nonce']  Security nonce.
	 *
	 * @return void
	 */
	public function oidc_verify_email() {
		// Ensure params are set.
		$iss    = sanitize_url( wp_unslash( $_REQUEST['iss'] ?? '' ) );
		$sub    = sanitize_key( wp_unslash( $_REQUEST['sub'] ?? '' ) );
		$server = absint( wp_unslash( $_REQUEST['server'] ?? '' ) );
		$email  = sanitize_email( wp_unslash( $_REQUEST['email'] ?? '' ) );
		$token  = sanitize_key( wp_unslash( $_REQUEST['token'] ?? '' ) );
		$nonce  = sanitize_key( wp_unslash( $_REQUEST['nonce'] ?? '' ) );
		if (
			empty( $_REQUEST['iss'] ) ||
			empty( $_REQUEST['sub'] ) ||
			empty( $_REQUEST['server'] ) ||
			empty( $_REQUEST['email'] ) ||
			empty( $_REQUEST['token'] ) ||
			empty( $_REQUEST['nonce'] )
		) {
			die();
		}

		// If user is logged in, log them out first before continuing below (else
		// the nonce won't match because nonce's are unique per user, and the nonce
		// was set for the "anonymous" user).
		if ( is_user_logged_in() ) {
			wp_logout();
			unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		}

		// Verify nonce.
		if ( ! wp_verify_nonce( $nonce, 'authorizer_oidc_verify_email_nonce_sub_' . $sub ) ) {
			wp_nonce_ays( 'authorizer_oidc_verify_email_nonce' );
			die();
		}

		// Validate email and token.
		$username_email_token = get_transient( 'authorizer_oidc_sub_' . $sub . '_iss_' . substr( $iss, 0, 108 ) . '_' . $server );
		if ( empty( $username_email_token ) ) {
			die();
		}
		$username_email_token = explode( ' , ', $username_email_token );
		if ( 3 !== count( $username_email_token ) ) {
			die();
		}
		if ( $email !== $username_email_token[1] || $token !== $username_email_token[2] ) {
			die();
		}

		// We now have a verified email from a valid OIDC login, so we can save the
		// user's iss+sub to a transient. This will be copied to user meta later
		// (when they return to the authentication flow after this).
		set_transient( 'authorizer_oidc_sub_for_' . $email, $sub, DAY_IN_SECONDS );
		set_transient( 'authorizer_oidc_iss_for_' . $email, $iss, DAY_IN_SECONDS );

		// Redirect back to OIDC authentication flow to complete the login.
		$querystring = array( 'external' => 'oidc' );
		if ( $server > 1 ) {
			$querystring['id'] = $server;
		}
		$url = add_query_arg( $querystring, wp_login_url( home_url() ) );
		wp_safe_redirect( $url );
	}
}
