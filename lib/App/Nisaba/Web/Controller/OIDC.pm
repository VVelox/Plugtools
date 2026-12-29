package App::Nisaba::Web::Controller::OIDC;

use Mojo::Base 'Mojolicious::Controller';
use Crypt::PK::RSA;
use Crypt::PRNG          qw(random_string_from);
use MIME::Base64         qw(encode_base64url);
use Mojo::JSON           qw(encode_json);
use App::Nisaba::WebUtil qw(hash_client_secret client_secret_is_hashed);

sub index {
	my $self = shift;

	my $clients;
	eval { $clients = $self->pt->getOIDCClients };
	if ($@) {
		# stash, not flash — flash only surfaces on the next request
		$self->stash( flash_error => "Failed to fetch OIDC clients: $@" );
		$clients = [];
	}

	my @sorted
		= sort { ( $a->get_value('oidcClientId') // '' ) cmp( $b->get_value('oidcClientId') // '' ) } @{$clients};

	$self->render(
		template      => 'oidc/index',
		clients       => \@sorted,
		provider_jwks => _provider_public_jwks($self),
	);
} ## end sub index

# The public half of the provider's signing key set, ready to display.
#
# Returns the JWK Set as a JSON string with all private components stripped,
# or '' when the provider has no key yet or it could not be read/parsed. The
# private material never reaches a template: only the fields a relying party
# needs to verify a signature are copied out.
#
#   my $json = _provider_public_jwks($self);   # '{"keys":[{"kty":"RSA",...}]}'
sub _provider_public_jwks {
	my ($self) = @_;

	my $entry;
	eval { $entry = $self->pt->getOIDCProviderEntry };
	return '' unless $entry;

	my $jwks_json = $entry->get_value('oidcProviderJwks') // '';
	return '' if $jwks_json eq '';

	my @public;
	eval {
		my $jwks = Mojo::JSON::decode_json($jwks_json);
		return unless ref $jwks->{keys} eq 'ARRAY';
		for my $key ( @{ $jwks->{keys} } ) {
			next unless ref $key eq 'HASH';
			my %pub = map { $_ => $key->{$_} } grep { defined $key->{$_} } qw(kty n e kid use alg key_ops);
			$pub{use} //= 'sig';
			push @public, \%pub;
		}
	};

	return @public ? encode_json( { keys => \@public } ) : '';
} ## end sub _provider_public_jwks

# Provision the provider's signing key set if it does not have one yet.
#
# The OP signs every ID token with this key and publishes its public half at
# /jwks, so an unprovisioned provider cannot issue RS256 tokens at all. Called
# when a client is registered so the first registration on a fresh install
# leaves a working provider rather than one that 500s at the token endpoint.
#
# Returns an error string, or '' when the provider now has a key (including
# the case where it already had one).
#
#   my $error = _ensure_provider_keys($self);
sub _ensure_provider_keys {
	my ($self) = @_;

	my $entry;
	my $lookup_error = $self->pt_call( sub { $entry = $self->pt->getOIDCProviderEntry } );
	return $lookup_error if $lookup_error;

	return '' if $entry && ( $entry->get_value('oidcProviderJwks') // '' ) ne '';

	return $self->pt_call( sub { $self->pt->setOIDCProviderJwks( { jwks => _generate_jwks() } ) } );
} ## end sub _ensure_provider_keys

# Rotate the provider's signing key set: a fresh private key goes first (the
# SSO provider signs with the first key holding private material) and previous
# keys are retained as public-only entries so ID tokens signed before the
# rotation keep verifying. POSTed from the OIDC client index.
sub provider_keys {
	my $self = shift;

	my $entry;
	my $lookup_error = $self->pt_call( sub { $entry = $self->pt->getOIDCProviderEntry } );
	if ($lookup_error) {
		$self->flash( error => "Failed to read the provider signing keys: $lookup_error" );
		return $self->redirect_to('oidc_index');
	}

	my $existing = $entry ? $entry->get_value('oidcProviderJwks') : undef;
	my $error    = $self->pt_call( sub { $self->pt->setOIDCProviderJwks( { jwks => _rotate_jwks($existing) } ) } );
	if ($error) {
		$self->flash( error => "Failed to rotate the provider signing keys: $error" );
		return $self->redirect_to('oidc_index');
	}

	$self->flash(
		success => ( defined $existing && $existing ne '' )
		? 'Provider signing key rotated; previous public keys retained for verification.'
		: 'Provider signing key generated.'
	);
	return $self->redirect_to('oidc_index');
} ## end sub provider_keys

sub add {
	my $self = shift;
	$self->render( template => 'oidc/add' );
}

sub _generate_id {
	return random_string_from( join( '', 'a' .. 'z', '0' .. '9' ), 24 );
}

sub _generate_secret {
	return random_string_from( join( '', 'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_' ), 48 );
}

sub _generate_kid {
	return random_string_from( join( '', 'a' .. 'z', '0' .. '9' ), 16 );
}

# Redirect-target check shared by create and the add-URI update actions.
#
# Args:
#   $uri  - the candidate URI
#   %opts - web => 1 to apply the rules OIDC Registration Section 2 puts on an
#           application_type of "web": the scheme must be https, and localhost
#           is not a valid host. Omit it for native clients, which legitimately
#           register a private-use scheme (com.example.app:/cb) or a loopback
#           http URI.
#
# Returns 1 when the URI may be registered, 0 otherwise. Rejects:
#
#   - anything that is not absolute, or that contains whitespace (which would
#     never match the exact comparison the authorization endpoint makes anyway)
#   - a fragment, which OIDC Core Section 3.1.2.1 forbids in a redirect_uri
#   - schemes that are not a transport at all. javascript: and data: are the
#     ones that matter: a registered javascript: URI reaches an href in the
#     admin UI, and neither is something an authorization code can be
#     delivered to.
#
#   _valid_redirect_uri( 'https://app.example.com/cb', web => 1 );   # 1
#   _valid_redirect_uri( 'javascript:alert(1)' );                    # 0
#   _valid_redirect_uri( 'https://app.example.com/cb#x' );           # 0
sub _valid_redirect_uri {
	my ( $uri, %opts ) = @_;

	return 0 unless defined $uri && $uri ne '';
	return 0 if $uri =~ /\s/;
	return 0 if $uri =~ /#/;

	my ($scheme) = $uri =~ m{^([A-Za-z][A-Za-z0-9+.-]*):};
	return 0 unless defined $scheme;
	return 0 if grep { lc($scheme) eq $_ } qw(javascript data vbscript file about blob);

	if ( $opts{web} ) {
		return 0 unless lc($scheme) eq 'https';
		return 0 if $uri =~ m{^https://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)}i;
	}

	return 1;
} ## end sub _valid_redirect_uri

# Check for the URIs that are only ever displayed: oidcClientURI, oidcLogoURI,
# oidcPolicyURI, oidcTosURI and the other informational fields.
#
# These end up in an href or an img src on the consent screen, in the SSO
# origin where the session cookie lives. A javascript: URI survives HTML
# escaping untouched, so validating on write is what stops an OIDC admin — or
# anyone who reaches the directory — turning a client registration into stored
# XSS against every user who signs in to it.
#
# Args:
#   $uri - the candidate URI; the empty string is allowed, since clearing an
#          optional field is a legitimate update
#
# Returns 1 when the URI is safe to store and render, 0 otherwise.
#
#   _valid_display_uri( 'https://app.example.com/privacy' );   # 1
#   _valid_display_uri( 'javascript:alert(document.cookie)' ); # 0
#   _valid_display_uri( '' );                                  # 1
sub _valid_display_uri {
	my ($uri) = @_;
	return 1 if !defined $uri || $uri eq '';
	return 0 if $uri =~ /\s/;
	return $uri =~ m{^https?://.}i ? 1 : 0;
}

# The message shown when _valid_redirect_uri turns a URI down. Named the
# specific rule rather than "invalid": for a web client the answer is almost
# always "it needs to be https", and a bare rejection sends the admin hunting.
#
# Args:
#   $uri              - the URI that was refused
#   $applicationType  - the client's oidcApplicationType, 'web' or 'native'
#
# Returns the message string.
sub _redirect_uri_complaint {
	my ( $uri, $applicationType ) = @_;

	return "Invalid redirect URI '$uri' — must not contain a fragment (OIDC Core 3.1.2.1)." if $uri =~ /#/;
	return "Invalid redirect URI '$uri' — must be an absolute URI with no whitespace."
		if $uri =~ /\s/ || $uri !~ m{^[A-Za-z][A-Za-z0-9+.-]*:};
	return "Invalid redirect URI '$uri' — web clients must use https and may not use localhost "
		. '(OIDC Registration 2). Register the client as native for a loopback or private-use scheme.'
		if ( $applicationType // 'web' ) eq 'web';
	return "Invalid redirect URI '$uri' — that scheme cannot receive an authorization code.";
} ## end sub _redirect_uri_complaint

# Generate a new RSA private key as a JWK hashref with kid/use/alg metadata.
sub _generate_jwk {
	my $rsa = Crypt::PK::RSA->new;
	$rsa->generate_key( 256, 65537 );    # 2048-bit key

	# export_key_jwk returns a JSON string; decode and add metadata
	my $priv_hash = Mojo::JSON::decode_json( $rsa->export_key_jwk('private') );
	$priv_hash->{kid} = _generate_kid();
	$priv_hash->{use} = 'sig';
	$priv_hash->{alg} = 'RS256';
	return $priv_hash;
} ## end sub _generate_jwk

# Generate an RSA key pair and return a JWK Set JSON string (with private key).
sub _generate_jwks {
	return encode_json( { keys => [ _generate_jwk() ] } );
}

# Rotate a JWK Set: a fresh private key goes first (the SSO provider signs
# with the first key holding private material), and previous keys are retained
# as public-only entries so ID tokens signed before the rotation keep verifying
# against the published JWKS. At most two old keys are kept.
sub _rotate_jwks {
	my ($old_json) = @_;

	my @retained;
	my $old = $old_json ? eval { Mojo::JSON::decode_json($old_json) } : undef;
	if ( $old && ref $old->{keys} eq 'ARRAY' ) {
		for my $key ( @{ $old->{keys} } ) {
			next unless ref $key eq 'HASH';
			my %pub = map { $_ => $key->{$_} } grep { defined $key->{$_} } qw(kty n e kid use alg);
			push @retained, \%pub if defined $pub{n} && defined $pub{e};
			last if @retained >= 2;
		}
	}

	return encode_json( { keys => [ _generate_jwk(), @retained ] } );
} ## end sub _rotate_jwks

sub create {
	my $self = shift;

	# Reject configurations the SSO provider will refuse to serve.
	my $clientType = $self->param('clientType') // 'confidential';
	if ( $clientType ne 'confidential' && $clientType ne 'public' ) {
		$self->flash( error => "Unknown client type '$clientType'." );
		return $self->redirect_to('oidc_add');
	}

	my $signingAlg = $self->param('signingAlg') // '';
	if ( $signingAlg ne '' && $signingAlg ne 'RS256' ) {
		$self->flash(
			error => "Unsupported signing algorithm '$signingAlg' — the SSO provider signs with RS256 only. "
				. 'Unsigned (none) and HS256 ID tokens are not permitted.' );
		return $self->redirect_to('oidc_add');
	}

	# Application type (derived from client type for convenience). It decides
	# how strictly the redirect URIs are checked, so resolve it first.
	my $applicationType = $self->param('applicationType') // 'web';
	if ( $applicationType ne 'web' && $applicationType ne 'native' ) {
		$self->flash( error => "Unknown application type '$applicationType'." );
		return $self->redirect_to('oidc_add');
	}

	my $redirect_text = $self->param('redirectURIs') // '';
	my @redirectURIs  = grep { $_ ne '' } map { s/^\s+|\s+$//gr } split /\r?\n/, $redirect_text;
	if ( !@redirectURIs ) {
		$self->flash( error => 'At least one redirect URI is required.' );
		return $self->redirect_to('oidc_add');
	}
	for my $uri (@redirectURIs) {
		unless ( _valid_redirect_uri( $uri, web => ( $applicationType eq 'web' ) ) ) {
			$self->flash( error => _redirect_uri_complaint( $uri, $applicationType ) );
			return $self->redirect_to('oidc_add');
		}
	}

	# The informational URIs reach an href or an img src on the consent screen.
	for my $field (qw(clientURI logoURI policyURI tosURI)) {
		my $value = $self->param($field) // '';
		next if _valid_display_uri($value);
		$self->flash( error => "Invalid $field '$value' — must be an http(s) URL." );
		return $self->redirect_to('oidc_add');
	}

	# Auto-generate client ID
	my $clientId = _generate_id();

	# Client type determines secret and auth method
	my $clientSecret;
	my $authMethod;
	if ( $clientType eq 'public' ) {
		$authMethod = 'none';
	} else {
		$clientSecret = _generate_secret();
		$authMethod   = 'client_secret_basic';
	}

	my %params;
	$params{clientId} = $clientId;
	# The directory gets the digest; the cleartext is shown to the admin once,
	# below, and then only exists in the relying party's configuration.
	$params{clientSecret} = hash_client_secret($clientSecret) if defined $clientSecret;
	$params{clientName}   = $self->param('clientName') // '';
	$params{authMethod}   = $authMethod;

	$params{idTokenSignedResponseAlg} = $signingAlg if $signingAlg ne '';

	$params{applicationType} = $applicationType;

	$params{subjectType} = $self->param('subjectType') // '';
	$params{clientURI}   = $self->param('clientURI')   // '';

	$params{redirectURIs} = \@redirectURIs;

	my $scope_text = $self->param('scopes') // '';
	$params{scopes} = [ grep { $_ ne '' } split /[\s,]+/, $scope_text ];

	my $grant_text = $self->param('grantTypes') // '';
	$params{grantTypes} = [ grep { $_ ne '' } split /[\s,]+/, $grant_text ];

	$params{responseTypes} = [ grep { $_ ne '' } @{ $self->every_param('responseTypes') } ];

	my $contact_text = $self->param('contacts') // '';
	$params{contacts} = [ grep { $_ ne '' } split /\r?\n/, $contact_text ];

	# Remove empty strings so addOIDCClient uses defaults
	for my $key (qw(clientName applicationType subjectType clientURI)) {
		delete $params{$key} if !defined $params{$key} || $params{$key} eq '';
	}
	for my $key (qw(redirectURIs scopes grantTypes responseTypes contacts)) {
		delete $params{$key} unless ref $params{$key} eq 'ARRAY' && @{ $params{$key} };
	}

	my $error = $self->pt_call( sub { $self->pt->addOIDCClient( \%params ) } );
	if ($error) {
		$self->flash( error => "Failed to add OIDC client: $error" );
		return $self->redirect_to('oidc_add');
	}

	# ID tokens are signed with the provider's key, not a per-client one: every
	# relying party validates against the single published JWK Set, so a key
	# per client would give no isolation while multiplying the private keys
	# able to forge a token for everyone. Provision it here so the first
	# registration on a fresh install leaves a provider that can actually sign.
	my $jwks_error = _ensure_provider_keys($self);
	if ($jwks_error) {
		return $self->_render_show(
			$clientId,
			flash_error   => "Client created but provider key generation failed: $jwks_error",
			new_client_id => $clientId,
			( defined $clientSecret ? ( new_client_secret => $clientSecret ) : () ),
		);
	}

	$self->_render_show(
		$clientId,
		flash_success => "OIDC client created successfully.",
		new_client_id => $clientId,
		( defined $clientSecret ? ( new_client_secret => $clientSecret ) : () ),
	);
} ## end sub create

# Render the show page directly instead of redirect+flash. Generated
# credentials are passed via the stash so they never transit the session
# cookie, which is signed but not encrypted.
sub _render_show {
	my ( $self, $clientId, %stash ) = @_;

	my $entry;
	eval { $entry = $self->pt->getOIDCClientEntry( { clientId => $clientId } ) };
	if ( $@ || $self->pt->error || !$entry ) {
		return $self->redirect_to( 'oidc_show', clientId => $clientId );
	}

	$self->render(
		template => 'oidc/show',
		entry    => $entry,
		clientId => $clientId,
		%stash,
	);
} ## end sub _render_show

sub show {
	my $self     = shift;
	my $clientId = $self->param('clientId');

	my $entry;
	eval { $entry = $self->pt->getOIDCClientEntry( { clientId => $clientId } ) };
	if ( $@ || $self->pt->error || !$entry ) {
		my $msg = $@ || $self->pt->errorString || "Client '$clientId' not found";
		$self->flash( error => "Failed to fetch OIDC client: $msg" );
		return $self->redirect_to('oidc_index');
	}

	$self->render(
		template => 'oidc/show',
		entry    => $entry,
		clientId => $clientId,
	);
} ## end sub show

sub update {
	my $self     = shift;
	my $clientId = $self->param('clientId');
	my $action   = $self->param('action') // '';

	# The informational URIs are rendered as an href or an img src on the
	# consent screen, in the SSO origin. A javascript: value there is stored
	# XSS against every user who signs in to the client, and HTML escaping does
	# nothing about it — the scheme has to be refused on the way in.
	if ( grep { $action eq $_ } qw(clientURI logoURI policyURI tosURI) ) {
		my $value = $self->param('value') // '';
		unless ( _valid_display_uri($value) ) {
			$self->flash( error => "Invalid $action '$value' — must be an http(s) URL." );
			return $self->redirect_to( 'oidc_show', clientId => $clientId );
		}
	}

	# Switching a client to application_type=web tightens what its redirect
	# URIs are allowed to be, so the ones already registered have to still pass.
	if ( $action eq 'applicationType' ) {
		my $value = $self->param('value') // '';
		if ( $value ne 'web' && $value ne 'native' ) {
			$self->flash( error => "Unknown application type '$value'." );
			return $self->redirect_to( 'oidc_show', clientId => $clientId );
		}
		if ( $value eq 'web' ) {
			my $entry;
			eval { $entry = $self->pt->getOIDCClientEntry( { clientId => $clientId } ) };
			my ($offender)
				= $entry ? grep { !_valid_redirect_uri( $_, web => 1 ) } $entry->get_value('oidcRedirectURI') : ();
			if ( defined $offender ) {
				$self->flash( error => "Cannot switch to application type 'web': the registered redirect URI "
						. "'$offender' would no longer be valid. Remove or replace it first." );
				return $self->redirect_to( 'oidc_show', clientId => $clientId );
			}
		} ## end if ( $value eq 'web' )
	} ## end if ( $action eq 'applicationType' )

	if ( $action eq 'defaultMaxAge' ) {
		my $value = $self->param('value') // '';
		if ( $value ne '' && $value !~ /\A\d+\z/ ) {
			$self->flash( error => "Invalid default max age '$value' — must be a whole number of seconds." );
			return $self->redirect_to( 'oidc_show', clientId => $clientId );
		}
	}

	# Reject updates that would leave the client in a state the SSO
	# provider refuses to serve.
	my %secret_auth = map { $_ => 1 } qw(client_secret_basic client_secret_post);
	if ( $action eq 'authMethod' || $action eq 'idTokenSignedResponseAlg' || $action eq 'clientSecret' ) {
		my $value = $self->param('value') // '';

		my $veto;
		if ( $action eq 'authMethod' && !$secret_auth{$value} && $value ne 'none' ) {
			# client_secret_jwt / private_key_jwt included: the SSO provider's
			# token endpoint does not implement them and fails closed on clients
			# registered for an unimplemented method.
			$veto = "Unsupported token endpoint auth method '$value' — the SSO provider supports "
				. 'client_secret_basic, client_secret_post, and none.';
		} elsif ( $action eq 'idTokenSignedResponseAlg' && $value ne 'RS256' ) {
			# RS256 is the only algorithm the provider signs with. 'none'
			# (unsigned) and clearing the value (which would fall back to
			# unsigned) are rejected along with everything else — an
			# admin-managed client must sign its tokens, and there is only one
			# way to do it. HS256 was dropped: it made the client secret a
			# symmetric signing key, which meant the relying party could mint
			# its own ID tokens and the secret could not be stored hashed.
			$veto = "Unsupported signing algorithm '$value' — the SSO provider signs with RS256 only. "
				. 'Unsigned (none) and HS256 ID tokens are not permitted.';
		} ## end elsif ( $action eq 'idTokenSignedResponseAlg'...)

		my $entry;
		if ( !$veto ) {
			eval { $entry = $self->pt->getOIDCClientEntry( { clientId => $clientId } ) };
		}
		if ($entry) {
			my $has_secret = ( $entry->get_value('oidcClientSecret') // '' ) ne '';
			if ( $action eq 'authMethod' && $secret_auth{$value} && !$has_secret ) {
				$veto = "Auth method '$value' requires a client secret — generate one first.";
			} elsif ( $action eq 'authMethod' && $value eq 'none' && $has_secret ) {
				# The provider reads 'none' as "this client cannot
				# authenticate, so do not ask it to". Leaving a secret behind
				# means the token endpoint accepts anyone presenting that
				# client_id while the entry still looks credentialled. PKCE
				# keeps that from being an authorization-code interception, but
				# it does open the client's own /revoke to strangers.
				$veto = "Auth method 'none' marks a public client, but this one still has a secret — "
					. 'clear the secret first, or pick a client_secret_* method.';
			} elsif ( $action eq 'idTokenSignedResponseAlg' && _provider_public_jwks($self) eq '' ) {
				# RS256 signs with the provider's key, which is shared by every
				# client and generated with the first registration.
				$veto = 'RS256 requires the provider signing key — generate it from the OIDC client list first.';
			} elsif ( $action eq 'clientSecret' && $value eq '' ) {
				my $am = $entry->get_value('oidcTokenEndpointAuthMethod') // '';
				if ( $secret_auth{$am} ) {
					$veto = "Cannot clear the client secret while the auth method is '$am'.";
				}
			}
		} ## end if ($entry)

		if ($veto) {
			$self->flash( error => $veto );
			return $self->redirect_to( 'oidc_show', clientId => $clientId );
		}
	} ## end if ( $action eq 'authMethod' || $action eq...)

	my $error;

	# Single-value attribute updates
	my %single_attrs = (
		clientName               => 'oidcClientName',
		clientSecret             => 'oidcClientSecret',
		clientURI                => 'oidcClientURI',
		logoURI                  => 'oidcLogoURI',
		policyURI                => 'oidcPolicyURI',
		tosURI                   => 'oidcTosURI',
		applicationType          => 'oidcApplicationType',
		authMethod               => 'oidcTokenEndpointAuthMethod',
		defaultMaxAge            => 'oidcDefaultMaxAge',
		idTokenSignedResponseAlg => 'oidcIdTokenSignedResponseAlg',
		softwareId               => 'oidcSoftwareId',
		softwareVersion          => 'oidcSoftwareVersion',
	);

	# Deliberately absent from the map above, and from the client page: the
	# registration fields the provider does not act on. Offering a control that
	# writes a value nothing reads is worse than offering nothing — an operator
	# who sets oidcIdTokenEncryptedResponseAlg has every reason to believe their
	# ID tokens are encrypted, and they are not.
	#
	#   oidcSubjectType                  pairwise subjects are not implemented;
	#                                    discovery advertises public only
	#   oidcSectorIdentifierURI          only meaningful for pairwise subjects
	#   oidcJwksURI                      signing uses the provider key, and
	#                                    client-supplied keys are never consumed
	#   oidcRequireAuthTime              auth_time is always in the ID token, so
	#                                    the request is satisfied unconditionally
	#   oidcInitiateLoginURI             third-party-initiated login is not
	#                                    implemented
	#   oidcIdTokenEncryptedResponse*    ) no JWE support anywhere
	#   oidcUserInfoSignedResponseAlg    ) UserInfo is served as plain JSON
	#   oidcUserInfoEncryptedResponse*   )
	#   oidcRequestObject*               request objects are refused outright at
	#                                    the authorization endpoint
	#   oidcTokenEndpointAuthSigningAlg  only applies to the *_jwt auth methods,
	#                                    which the token endpoint refuses
	#
	# The schema still carries them for completeness, and an entry that already
	# has one keeps it; the admin UI simply will not set one.

	if ( $action eq 'regenerateSecret' ) {
		my $new_secret = _generate_secret();
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientUpdate(
					{
						clientId  => $clientId,
						attribute => 'oidcClientSecret',
						value     => hash_client_secret($new_secret),
					}
				);
			}
		);
		if ( !$error ) {
			return $self->_render_show(
				$clientId,
				flash_success     => "Client secret regenerated.",
				new_client_secret => $new_secret,
			);
		}
	} elsif ( $action eq 'hashSecret' ) {
		# Convert a secret written before hashing existed, without making the
		# relying party reconfigure: the cleartext is still in the directory at
		# this point, so it can be digested in place and keeps working.
		my $entry;
		eval { $entry = $self->pt->getOIDCClientEntry( { clientId => $clientId } ) };
		my $stored = $entry ? ( $entry->get_value('oidcClientSecret') // '' ) : '';

		if ( $stored eq '' || client_secret_is_hashed($stored) ) {
			$self->flash( error => 'There is no cleartext client secret to convert.' );
			return $self->redirect_to( 'oidc_show', clientId => $clientId );
		}

		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientUpdate(
					{
						clientId  => $clientId,
						attribute => 'oidcClientSecret',
						value     => hash_client_secret($stored),
					}
				);
			}
		);
		if ( !$error ) {
			$self->flash( success => 'Client secret converted to a hash; the client keeps its existing secret.' );
			return $self->redirect_to( 'oidc_show', clientId => $clientId );
		}
	} elsif ( $action eq 'clientSecret' && ( $self->param('value') // '' ) ne '' ) {
		# An admin-supplied secret is hashed like any other.
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientUpdate(
					{
						clientId  => $clientId,
						attribute => 'oidcClientSecret',
						value     => hash_client_secret( $self->param('value') ),
					}
				);
			}
		);
	} elsif ( exists $single_attrs{$action} ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientUpdate(
					{
						clientId  => $clientId,
						attribute => $single_attrs{$action},
						value     => $self->param('value'),
					}
				);
			}
		);
	} elsif ( $action eq 'redirectURI_add' ) {
		# Same validation as create, against the client's registered
		# application type: a relative, fragmented or non-transport URI would
		# never match the exact-comparison redirect check anyway, and web
		# clients are held to https (OIDC Registration 2).
		my $uri = $self->param('value') // '';
		my $entry;
		eval { $entry = $self->pt->getOIDCClientEntry( { clientId => $clientId } ) };
		my $applicationType = $entry ? ( $entry->get_value('oidcApplicationType') // 'web' ) : 'web';
		unless ( _valid_redirect_uri( $uri, web => ( $applicationType eq 'web' ) ) ) {
			$self->flash( error => _redirect_uri_complaint( $uri, $applicationType ) );
			return $self->redirect_to( 'oidc_show', clientId => $clientId );
		}
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientAddMultiValue(
					{ clientId => $clientId, attribute => 'oidcRedirectURI', value => $uri } );
			}
		);
	} elsif ( $action eq 'redirectURI_remove' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientRemoveMultiValue(
					{ clientId => $clientId, attribute => 'oidcRedirectURI', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'scope_add' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientAddMultiValue(
					{ clientId => $clientId, attribute => 'oidcScope', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'scope_remove' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientRemoveMultiValue(
					{ clientId => $clientId, attribute => 'oidcScope', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'grantType_add' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientAddMultiValue(
					{ clientId => $clientId, attribute => 'oidcGrantType', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'grantType_remove' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientRemoveMultiValue(
					{ clientId => $clientId, attribute => 'oidcGrantType', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'responseType_add' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientAddMultiValue(
					{ clientId => $clientId, attribute => 'oidcResponseType', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'responseType_remove' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientRemoveMultiValue(
					{ clientId => $clientId, attribute => 'oidcResponseType', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'contact_add' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientAddMultiValue(
					{ clientId => $clientId, attribute => 'oidcContact', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'contact_remove' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientRemoveMultiValue(
					{ clientId => $clientId, attribute => 'oidcContact', value => $self->param('value') } );
			}
		);
	} elsif ( $action eq 'postLogoutRedirectURI_add' ) {
		# The browser is sent here after logout, so the same scheme rules apply
		# as for a redirect URI.
		my $uri = $self->param('value') // '';
		my $entry;
		eval { $entry = $self->pt->getOIDCClientEntry( { clientId => $clientId } ) };
		my $applicationType = $entry ? ( $entry->get_value('oidcApplicationType') // 'web' ) : 'web';
		unless ( _valid_redirect_uri( $uri, web => ( $applicationType eq 'web' ) ) ) {
			$self->flash(
				error => 'Invalid post-logout redirect URI. ' . _redirect_uri_complaint( $uri, $applicationType ) );
			return $self->redirect_to( 'oidc_show', clientId => $clientId );
		}
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientAddMultiValue(
					{
						clientId  => $clientId,
						attribute => 'oidcPostLogoutRedirectURI',
						value     => $uri
					}
				);
			}
		);
	} elsif ( $action eq 'postLogoutRedirectURI_remove' ) {
		$error = $self->pt_call(
			sub {
				$self->pt->oidcClientRemoveMultiValue(
					{
						clientId  => $clientId,
						attribute => 'oidcPostLogoutRedirectURI',
						value     => $self->param('value')
					}
				);
			}
		);
	} else {
		$self->flash( error => "Unknown action: $action" );
		return $self->redirect_to( 'oidc_show', clientId => $clientId );
	}

	if ($error) {
		$self->flash( error => "Failed to update OIDC client '$clientId': $error" );
		return $self->redirect_to( 'oidc_show', clientId => $clientId );
	}

	$self->flash( success => "OIDC client '$clientId' updated successfully." );
	$self->redirect_to( 'oidc_show', clientId => $clientId );
} ## end sub update

sub delete {
	my $self     = shift;
	my $clientId = $self->param('clientId');

	my $error = $self->pt_call( sub { $self->pt->deleteOIDCClient($clientId) } );
	if ($error) {
		$self->flash( error => "Failed to delete OIDC client '$clientId': $error" );
		return $self->redirect_to( 'oidc_show', clientId => $clientId );
	}

	# Grants go after the LDAP entry, not before: with the entry gone the SSO
	# app issues no new ones. The client is already deleted by now, so a
	# failure here is reported next to the success rather than instead of it.
	if ( !eval { $self->sso_storage->purge_client($clientId); 1 } ) {
		my $purge_error = $@;
		$self->app->log->error("Failed to remove the SSO grants of deleted OIDC client '$clientId': $purge_error");
		$self->flash( error =>
				"The SSO grants of '$clientId' could not be removed. Do not reuse this client ID: $purge_error" );
	}

	$self->flash( success => "OIDC client '$clientId' deleted successfully." );
	$self->redirect_to('oidc_index');
} ## end sub delete

1;
