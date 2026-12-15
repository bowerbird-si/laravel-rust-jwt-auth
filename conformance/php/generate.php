<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Carbon\Carbon;
use Composer\InstalledVersions;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\Route;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Eddsa;
use Lcobucci\JWT\Signer\Key\InMemory;
use PHPOpenSourceSaver\JWTAuth\Blacklist;
use PHPOpenSourceSaver\JWTAuth\Claims\Factory as ClaimFactory;
use PHPOpenSourceSaver\JWTAuth\Contracts\JWTSubject;
use PHPOpenSourceSaver\JWTAuth\Contracts\Providers\Auth as AuthContract;
use PHPOpenSourceSaver\JWTAuth\Contracts\Providers\Storage as StorageContract;
use PHPOpenSourceSaver\JWTAuth\Exceptions\InvalidClaimException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\JWTException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\SecretMissingException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\TokenBlacklistedException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\TokenExpiredException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\TokenInvalidException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\UserNotDefinedException;
use PHPOpenSourceSaver\JWTAuth\Factory as PayloadFactory;
use PHPOpenSourceSaver\JWTAuth\Http\Middleware\Authenticate as AuthenticateMiddleware;
use PHPOpenSourceSaver\JWTAuth\Http\Middleware\AuthenticateAndRenew as RenewMiddleware;
use PHPOpenSourceSaver\JWTAuth\Http\Middleware\Check as CheckMiddleware;
use PHPOpenSourceSaver\JWTAuth\Http\Middleware\RefreshToken as RefreshMiddleware;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\AuthHeaders;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\Cookies;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\InputSource;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\Parser;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\QueryString;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\RouteParams;
use PHPOpenSourceSaver\JWTAuth\JWT;
use PHPOpenSourceSaver\JWTAuth\JWTAuth;
use PHPOpenSourceSaver\JWTAuth\JWTGuard;
use PHPOpenSourceSaver\JWTAuth\Manager;
use PHPOpenSourceSaver\JWTAuth\Providers\JWT\Lcobucci;
use PHPOpenSourceSaver\JWTAuth\Token;
use PHPOpenSourceSaver\JWTAuth\Validators\PayloadValidator;
use PHPOpenSourceSaver\JWTAuth\Validators\TokenValidator;
use Symfony\Component\HttpKernel\Exception\UnauthorizedHttpException;

// Clear any JWT_* environment variables so config defaults are pure.
foreach (array_keys($_ENV) as $key) {
    if (str_starts_with((string) $key, 'JWT_')) {
        unset($_ENV[$key]);
        putenv($key);
    }
}
foreach (array_keys($_SERVER) as $key) {
    if (str_starts_with((string) $key, 'JWT_')) {
        unset($_SERVER[$key]);
    }
}

$root = dirname(__DIR__, 2);
$casesDir = $root . '/conformance/cases';
$fixturesDir = $root . '/conformance/fixtures';
$vendorPkgDir = __DIR__ . '/vendor/php-open-source-saver/jwt-auth';

if (!is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0777, true);
}

$readJson = static function (string $path): array {
    return json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
};

$writeJson = static function (string $path, array $data): void {
    file_put_contents(
        $path,
        json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n"
    );
};

$b64urlEncode = static function (string $bytes): string {
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
};

$b64urlDecode = static function (string $str): string {
    $pad = strlen($str) % 4;
    if ($pad > 0) {
        $str .= str_repeat('=', 4 - $pad);
    }
    return (string) base64_decode(strtr($str, '-_', '+/'), true);
};

$keys = $readJson($casesDir . '/keys.json');

// ---------------------------------------------------------------------------
// Deterministic in-memory Storage / User / UserProvider stubs for PHP oracle
// ---------------------------------------------------------------------------
final class ArrayStorage implements StorageContract
{
    /** @var array<string, array{value: mixed, minutes: int|null}> */
    public array $items = [];

    public function add($key, $value, $minutes)
    {
        $this->items[(string) $key] = ['value' => $value, 'minutes' => (int) $minutes];
    }

    public function forever($key, $value)
    {
        $this->items[(string) $key] = ['value' => $value, 'minutes' => null];
    }

    public function get($key)
    {
        return $this->items[(string) $key]['value'] ?? null;
    }

    public function destroy($key)
    {
        $existed = array_key_exists((string) $key, $this->items);
        unset($this->items[(string) $key]);
        return $existed;
    }

    public function flush()
    {
        $this->items = [];
    }
}

final class TestUser implements Authenticatable, JWTSubject
{
    public function __construct(
        public string $id,
        public string $email,
        public string $password,
        public array $customClaims = [],
    ) {}

    public function getAuthIdentifierName() { return 'id'; }
    public function getAuthIdentifier() { return $this->id; }
    public function getAuthPasswordName() { return 'password'; }
    public function getAuthPassword() { return $this->password; }
    public function getRememberToken() { return ''; }
    public function setRememberToken($value) {}
    public function getRememberTokenName() { return ''; }
    public function getJWTIdentifier() { return $this->id; }
    public function getJWTCustomClaims() { return $this->customClaims; }
}

final class TestUserProvider implements UserProvider
{
    /** @param array<string, TestUser> $users */
    public function __construct(
        private array $users,
        private string $modelName = TestUser::class,
    ) {}

    public function getModel(): string { return $this->modelName; }
    public function retrieveById($identifier) { return $this->users[(string) $identifier] ?? null; }
    public function retrieveByToken($identifier, #[\SensitiveParameter] $token) { return null; }
    public function updateRememberToken(Authenticatable $user, #[\SensitiveParameter] $token) {}
    public function retrieveByCredentials(#[\SensitiveParameter] array $credentials)
    {
        foreach ($this->users as $u) {
            if (($credentials['email'] ?? null) === $u->email) {
                return $u;
            }
        }
        return null;
    }
    public function validateCredentials(Authenticatable $user, #[\SensitiveParameter] array $credentials)
    {
        return ($credentials['password'] ?? null) === $user->getAuthPassword();
    }
    public function rehashPasswordIfRequired(Authenticatable $user, #[\SensitiveParameter] array $credentials, bool $force = false) {}
}

final class TestAuthAdapter implements AuthContract
{
    private ?TestUser $current = null;
    public function __construct(private TestUserProvider $provider) {}

    public function byCredentials(array $credentials = [])
    {
        $u = $this->provider->retrieveByCredentials($credentials);
        if ($u && $this->provider->validateCredentials($u, $credentials)) {
            $this->current = $u;
            return true;
        }
        return false;
    }

    public function byId($id)
    {
        $u = $this->provider->retrieveById($id);
        if ($u) {
            $this->current = $u;
            return true;
        }
        return false;
    }

    public function user() { return $this->current; }
}

$makeProvider = static function (string $algo, string $keyRef) use ($keys): Lcobucci {
    if ($algo === 'EdDSA') {
        $secretRaw = base64_decode($keys['ed25519']['sodium_secret_base64'], true);
        $publicRaw = $keyRef === 'ed25519_alt'
            ? base64_decode($keys['ed25519']['alt_public_base64'], true)
            : base64_decode($keys['ed25519']['raw_public_base64'], true);
        $cfg = Configuration::forAsymmetricSigner(
            new Eddsa(),
            InMemory::plainText($secretRaw),
            InMemory::plainText($publicRaw),
        );
        $cfg->setValidationConstraints(
            new \Lcobucci\JWT\Validation\Constraint\SignedWith(
                new Eddsa(),
                InMemory::plainText($publicRaw),
            )
        );
        return new Lcobucci('unused-when-config-passed', 'HS256', ['public' => null, 'private' => null, 'passphrase' => null], $cfg);
    }

    if (str_starts_with($algo, 'HS')) {
        $secret = $keys['hmac'][$keyRef];
        return new Lcobucci($secret, $algo, ['public' => null, 'private' => null, 'passphrase' => null]);
    }

    $keyPair = match ($keyRef) {
        'rsa2048' => ['private' => $keys['rsa2048']['private_pem'], 'public' => $keys['rsa2048']['public_pem'], 'passphrase' => null],
        'rsa2048_alt' => ['private' => $keys['rsa2048']['private_pem'], 'public' => $keys['rsa2048_alt']['public_pem'], 'passphrase' => null],
        'rsa2048_encrypted' => ['private' => $keys['rsa2048_encrypted']['private_pem'], 'public' => $keys['rsa2048_encrypted']['public_pem'], 'passphrase' => $keys['rsa2048_encrypted']['passphrase']],
        'rsa1024_weak' => ['private' => $keys['rsa1024_weak']['private_pem'], 'public' => $keys['rsa1024_weak']['public_pem'], 'passphrase' => null],
        'ec_p256' => ['private' => $keys['ec_p256']['private_pem'], 'public' => $keys['ec_p256']['public_pem'], 'passphrase' => null],
        'ec_p256_alt' => ['private' => $keys['ec_p256']['private_pem'], 'public' => $keys['ec_p256_alt']['public_pem'], 'passphrase' => null],
        'ec_p384' => ['private' => $keys['ec_p384']['private_pem'], 'public' => $keys['ec_p384']['public_pem'], 'passphrase' => null],
        'ec_p521' => ['private' => $keys['ec_p521']['private_pem'], 'public' => $keys['ec_p521']['public_pem'], 'passphrase' => null],
        default => throw new RuntimeException("Unknown keyRef: $keyRef"),
    };

    return new Lcobucci(null, $algo, $keyPair);
};

$exceptionShortName = static function (Throwable $e): string {
    return (new ReflectionClass($e))->getShortName();
};

// ---------------------------------------------------------------------------
// 1. config-defaults.json
// ---------------------------------------------------------------------------
$defaultConfig = require $vendorPkgDir . '/config/config.php';
$configCasesInput = $readJson($casesDir . '/config-defaults.json');
$configFixtures = [];
foreach ($configCasesInput['cases'] as $case) {
    $key = $case['key'];
    $configFixtures[] = [
        'id' => $case['id'],
        'key' => $key,
        'default' => $defaultConfig[$key],
    ];
}
$writeJson($fixturesDir . '/config-defaults.json', [
    'schema' => 1,
    'cases' => $configFixtures,
]);

// ---------------------------------------------------------------------------
// 2. signing.json
// ---------------------------------------------------------------------------
$signingInput = $readJson($casesDir . '/signing.json');
Carbon::setTestNow(Carbon::createFromTimestampUTC($signingInput['now']));
$baseClaims = $signingInput['base_claims'];
$signingFixtures = [];

foreach ($signingInput['cases'] as $case) {
    $id = $case['id'];
    $kind = $case['kind'];
    $entry = ['id' => $id, 'kind' => $kind];

    if ($kind === 'encode_decode' || $kind === 'encode_decode_eddsa') {
        $provider = $makeProvider($case['algo'], $case['key_ref']);
        $tokenStr = $provider->encode($baseClaims);
        $decoded = $provider->decode($tokenStr);
        $parts = explode('.', $tokenStr);
        $header = json_decode($b64urlDecode($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        ksort($decoded);
        $entry['algo'] = $case['algo'];
        $entry['key_ref'] = $case['key_ref'];
        $entry['token'] = $tokenStr;
        $entry['header'] = $header;
        $entry['decoded_claims'] = $decoded;
        $entry['signature_bytes'] = strlen($b64urlDecode($parts[2]));
    } elseif ($kind === 'encode_decode_ecdsa') {
        $provider = $makeProvider($case['algo'], $case['key_ref']);
        // 1) Verify the fixed pre-signed PHP reference token in keys.json
        $refToken = $keys['reference_ecdsa_tokens'][$case['algo']];
        $decodedRef = $provider->decode($refToken);
        ksort($decodedRef);
        $refParts = explode('.', $refToken);
        $refHeader = json_decode($b64urlDecode($refParts[0]), true, 512, JSON_THROW_ON_ERROR);

        // 2) Also perform a fresh encode -> decode roundtrip in PHP and check deterministic facts
        $freshToken = $provider->encode($baseClaims);
        $decodedFresh = $provider->decode($freshToken);
        ksort($decodedFresh);
        $freshParts = explode('.', $freshToken);

        $entry['algo'] = $case['algo'];
        $entry['key_ref'] = $case['key_ref'];
        $entry['reference_token_verified'] = true;
        $entry['fresh_roundtrip_verified'] = ($decodedFresh === $decodedRef);
        $entry['header'] = $refHeader;
        $entry['decoded_claims'] = $decodedRef;
        $entry['signature_bytes'] = strlen($b64urlDecode($freshParts[2]));
        $entry['expected_sig_bytes'] = $case['expected_sig_bytes'];
    } elseif ($kind === 'encode_decode_custom') {
        $provider = $makeProvider($case['algo'], $case['key_ref']);
        $claims = array_merge($baseClaims, $case['extra_claims']);
        $tokenStr = $provider->encode($claims);
        $decoded = $provider->decode($tokenStr);
        ksort($decoded);
        $entry['algo'] = $case['algo'];
        $entry['key_ref'] = $case['key_ref'];
        $entry['token'] = $tokenStr;
        $entry['decoded_claims'] = $decoded;
    } elseif ($kind === 'decode_mismatch') {
        $signer = $makeProvider($case['sign_algo'], $case['sign_key_ref']);
        $verifier = $makeProvider($case['verify_algo'], $case['verify_key_ref']);
        $tokenStr = $signer->encode($baseClaims);
        $ok = false;
        $errClass = null;
        try {
            $verifier->decode($tokenStr);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['sign_algo'] = $case['sign_algo'];
        $entry['verify_algo'] = $case['verify_algo'];
        $entry['verify_key_ref'] = $case['verify_key_ref'];
        $entry['verified'] = $ok;
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'tampered_payload') {
        $provider = $makeProvider($case['algo'], $case['key_ref']);
        $tokenStr = $provider->encode($baseClaims);
        $parts = explode('.', $tokenStr);
        $tamperedClaims = $baseClaims;
        $tamperedClaims['sub'] = '999';
        $tamperedToken = $parts[0] . '.' . $b64urlEncode(json_encode($tamperedClaims, JSON_UNESCAPED_SLASHES)) . '.' . $parts[2];
        $ok = false;
        $errClass = null;
        try {
            $provider->decode($tamperedToken);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['token'] = $tamperedToken;
        $entry['verified'] = $ok;
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'alg_none') {
        $verifier = $makeProvider($case['verify_algo'], $case['verify_key_ref']);
        $headerB64 = $b64urlEncode(json_encode(['typ' => 'JWT', 'alg' => 'none'], JSON_UNESCAPED_SLASHES));
        $payloadB64 = $b64urlEncode(json_encode($baseClaims, JSON_UNESCAPED_SLASHES));
        $noneToken = $headerB64 . '.' . $payloadB64 . '.';
        $ok = false;
        $errClass = null;
        try {
            $verifier->decode($noneToken);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['token'] = $noneToken;
        $entry['verified'] = $ok;
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'alg_confusion_hs_with_rsa_pub') {
        // Forge an HS256 token signed with the RSA public key PEM bytes, then verify with RS256 provider
        $rsaPubPem = $keys['rsa2048']['public_pem'];
        $forgedHeader = $b64urlEncode(json_encode(['typ' => 'JWT', 'alg' => 'HS256'], JSON_UNESCAPED_SLASHES));
        $forgedPayload = $b64urlEncode(json_encode($baseClaims, JSON_UNESCAPED_SLASHES));
        $forgedSig = $b64urlEncode(hash_hmac('sha256', $forgedHeader . '.' . $forgedPayload, $rsaPubPem, true));
        $forgedToken = $forgedHeader . '.' . $forgedPayload . '.' . $forgedSig;
        $verifier = $makeProvider($case['verify_algo'], $case['verify_key_ref']);
        $ok = false;
        $errClass = null;
        try {
            $verifier->decode($forgedToken);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['token'] = $forgedToken;
        $entry['verified'] = $ok;
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'weak_key') {
        $ok = false;
        $errClass = null;
        try {
            $provider = $makeProvider($case['algo'], $case['key_ref']);
            $provider->encode($baseClaims);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['algo'] = $case['algo'];
        $entry['key_ref'] = $case['key_ref'];
        $entry['accepted'] = $ok;
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'secret_missing') {
        $ok = false;
        $errClass = null;
        try {
            new Lcobucci(null, 'HS256', ['public' => null, 'private' => null, 'passphrase' => null]);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['accepted'] = $ok;
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'unknown_algo') {
        $ok = false;
        $errClass = null;
        try {
            new Lcobucci($keys['hmac']['hs256_secret'], $case['algo'], ['public' => null, 'private' => null, 'passphrase' => null]);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['algo'] = $case['algo'];
        $entry['accepted'] = $ok;
        $entry['exception_class'] = $errClass;
    }

    $signingFixtures[] = $entry;
}
$writeJson($fixturesDir . '/signing.json', [
    'schema' => 1,
    'cases' => $signingFixtures,
]);

// ---------------------------------------------------------------------------
// 3. claims-and-validation.json
// ---------------------------------------------------------------------------
$claimsInput = $readJson($casesDir . '/claims-and-validation.json');
$claimsFixtures = [];

foreach ($claimsInput['cases'] as $case) {
    $id = $case['id'];
    $kind = $case['kind'];
    $entry = ['id' => $id, 'kind' => $kind];

    if ($kind === 'token_structure') {
        $validator = new TokenValidator();
        $ok = false;
        $errClass = null;
        $errMsg = null;
        try {
            $validator->check($case['token']);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
            $errMsg = $e->getMessage();
        }
        $entry['token'] = $case['token'];
        $entry['valid'] = $ok;
        $entry['exception_class'] = $errClass;
        $entry['exception_message'] = $errMsg;
    } elseif ($kind === 'factory_defaults') {
        Carbon::setTestNow(Carbon::createFromTimestampUTC($claimsInput['now']));
        $req = Request::create($case['request_url'], 'POST');
        $cf = (new ClaimFactory($req))->setTTL($case['ttl']);
        $pv = new PayloadValidator();
        if ($case['ttl'] === null) {
            $pv->setRequiredClaims(['iss', 'iat', 'nbf', 'sub', 'jti']);
        }
        $factory = new PayloadFactory($cf, $pv);
        $payload = $factory->customClaims(['sub' => '42'])->make();
        $arr = $payload->toArray();
        $jti1 = $arr['jti'];
        $jti2 = $cf->make('jti')->getValue();
        $entry['ttl'] = $case['ttl'];
        $entry['iss'] = $arr['iss'];
        $entry['iat'] = $arr['iat'];
        $entry['nbf'] = $arr['nbf'];
        $entry['has_exp'] = array_key_exists('exp', $arr);
        $entry['exp'] = $arr['exp'] ?? null;
        $entry['sub'] = $arr['sub'];
        $entry['jti_length'] = strlen((string) $jti1);
        $entry['jti_alphanumeric'] = ctype_alnum((string) $jti1);
        $entry['jti_unique'] = ($jti1 !== $jti2);
    } elseif ($kind === 'factory_custom_override') {
        Carbon::setTestNow(Carbon::createFromTimestampUTC($claimsInput['now']));
        $req = Request::create($case['request_url'], 'POST');
        $cf = (new ClaimFactory($req))->setTTL($case['ttl']);
        $pv = new PayloadValidator();
        $factory = new PayloadFactory($cf, $pv);
        $provider = $makeProvider('HS256', 'hs256_secret');
        $storage = new ArrayStorage();
        $blacklist = new Blacklist($storage);
        $manager = new Manager($provider, $blacklist, $factory);
        $jwt = new JWT($manager, new Parser($req, []));
        $user = new TestUser('42', 'user@example.test', 'synthetic-pw', $case['subject_claims']);
        $payload = $jwt->claims($case['inline_claims'])->makePayload($user);
        $arr = $payload->toArray();
        $entry['role'] = $arr['role'];
        $entry['tenant'] = $arr['tenant'];
        $entry['sub'] = $arr['sub'];
        $entry['prv'] = $arr['prv'];
        $entry['expected_prv'] = sha1(TestUser::class);
    } elseif ($kind === 'payload_validate') {
        Carbon::setTestNow(Carbon::createFromTimestampUTC($case['now']));
        $req = Request::create('https://api.example.test', 'GET');
        $cf = (new ClaimFactory($req))->setLeeway($case['leeway']);
        $pv = new PayloadValidator();
        if (array_key_exists('required_claims', $case)) {
            $pv->setRequiredClaims($case['required_claims']);
        }
        if (array_key_exists('refresh_ttl', $case)) {
            $pv->setRefreshTTL($case['refresh_ttl']);
        }
        $factory = (new PayloadFactory($cf, $pv))
            ->setRefreshFlow((bool) ($case['refresh_flow'] ?? false))
            ->setDefaultClaims([]);
        $ok = false;
        $errClass = null;
        $errMsg = null;
        try {
            $factory->customClaims($case['claims'])->make(true);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
            $errMsg = $e->getMessage();
        }
        $entry['now'] = $case['now'];
        $entry['leeway'] = $case['leeway'];
        $entry['refresh_flow'] = (bool) ($case['refresh_flow'] ?? false);
        $entry['valid'] = $ok;
        $entry['exception_class'] = $errClass;
        $entry['exception_message'] = $errMsg;
    } elseif ($kind === 'subject_lock') {
        Carbon::setTestNow(Carbon::createFromTimestampUTC($claimsInput['now']));
        $req = Request::create('https://api.example.test', 'GET');
        $provider = $makeProvider('HS256', 'hs256_secret');
        $blacklist = new Blacklist(new ArrayStorage());
        $factory = new PayloadFactory(new ClaimFactory($req), new PayloadValidator());
        $manager = new Manager($provider, $blacklist, $factory);
        $jwt = new JWT($manager, new Parser($req, []));
        $prvA = sha1($case['model_a']);
        $prvB = sha1($case['model_b']);
        $tokWithPrv = $provider->encode([
            'iss' => 'https://api.example.test',
            'iat' => $claimsInput['now'],
            'nbf' => $claimsInput['now'],
            'exp' => $claimsInput['now'] + 3600,
            'sub' => '42',
            'jti' => 'jti-prv-1',
            'prv' => $prvA,
        ]);
        $tokWithoutPrv = $provider->encode([
            'iss' => 'https://api.example.test',
            'iat' => $claimsInput['now'],
            'nbf' => $claimsInput['now'],
            'exp' => $claimsInput['now'] + 3600,
            'sub' => '42',
            'jti' => 'jti-prv-2',
        ]);
        $entry['model_a'] = $case['model_a'];
        $entry['model_b'] = $case['model_b'];
        $entry['model_a_sha1'] = $prvA;
        $entry['model_b_sha1'] = $prvB;
        $entry['match_same_model'] = $jwt->setToken($tokWithPrv)->checkSubjectModel($case['model_a']);
        $entry['match_other_model'] = $jwt->setToken($tokWithPrv)->checkSubjectModel($case['model_b']);
        $entry['match_when_prv_absent'] = $jwt->setToken($tokWithoutPrv)->checkSubjectModel($case['model_b']);
    } elseif ($kind === 'payload_matches') {
        Carbon::setTestNow(Carbon::createFromTimestampUTC($case['now']));
        $req = Request::create('https://api.example.test', 'GET');
        $factory = new PayloadFactory(new ClaimFactory($req), new PayloadValidator());
        $payload = $factory->customClaims(['sub' => 42, 'jti' => 'jti-m1', 'role' => 'admin'])->make(true);
        $immutableErr = null;
        try {
            $payload['sub'] = '99';
        } catch (Throwable $e) {
            $immutableErr = $exceptionShortName($e);
        }
        $entry['has_sub'] = $payload->hasKey('sub');
        $entry['has_missing'] = $payload->hasKey('nope');
        $entry['matches_loose_int_str'] = $payload->matches(['sub' => '42']);
        $entry['matches_strict_int_str'] = $payload->matchesStrict(['sub' => '42']);
        $entry['matches_strict_exact'] = $payload->matchesStrict(['sub' => 42, 'role' => 'admin']);
        $entry['matches_empty'] = $payload->matches([]);
        $entry['immutable_exception'] = $immutableErr;
    }

    $claimsFixtures[] = $entry;
}
$writeJson($fixturesDir . '/claims-and-validation.json', [
    'schema' => 1,
    'cases' => $claimsFixtures,
]);

// ---------------------------------------------------------------------------
// 4. manager-and-blacklist.json
// ---------------------------------------------------------------------------
$mbInput = $readJson($casesDir . '/manager-and-blacklist.json');
$mbFixtures = [];

$makeManagerEnv = static function (
    int $now,
    int $ttl = 60,
    ?int $refreshTtl = 20160,
    int $gracePeriod = 0,
    bool $blacklistEnabled = true,
    bool $showBlacklistException = true,
    bool $refreshIat = false,
    array $persistentClaims = [],
    ?array $requiredClaims = null,
) use ($makeProvider): array {
    Carbon::setTestNow(Carbon::createFromTimestampUTC($now));
    $req = Request::create('https://api.example.test/auth/login', 'POST');
    $provider = $makeProvider('HS256', 'hs256_secret');
    $storage = new ArrayStorage();
    $blacklist = (new Blacklist($storage))
        ->setGracePeriod($gracePeriod)
        ->setRefreshTTL($refreshTtl ?? 0);
    $cf = (new ClaimFactory($req))->setTTL($ttl);
    $pv = (new PayloadValidator())->setRefreshTTL($refreshTtl);
    if ($requiredClaims !== null) {
        $pv->setRequiredClaims($requiredClaims);
    }
    $factory = new PayloadFactory($cf, $pv);
    $manager = (new Manager($provider, $blacklist, $factory))
        ->setBlacklistEnabled($blacklistEnabled)
        ->setBlackListExceptionEnabled($showBlacklistException)
        ->setRefreshIat($refreshIat)
        ->setPersistentClaims($persistentClaims);
    return [$manager, $blacklist, $storage, $factory];
};

foreach ($mbInput['cases'] as $case) {
    $id = $case['id'];
    $kind = $case['kind'];
    $now = $mbInput['now'];
    $entry = ['id' => $id, 'kind' => $kind];

    if ($kind === 'invalidate') {
        [$manager, $blacklist, $storage, $factory] = $makeManagerEnv($now, 60, 20160, $case['grace_period']);
        $payload = $factory->customClaims(['sub' => '42', 'jti' => 'jti-inv-1'])->make(true);
        $tok = $manager->encode($payload);
        $manager->invalidate($tok, $case['force_forever']);
        Carbon::setTestNow(Carbon::createFromTimestampUTC($now + $case['check_offset_secs']));
        $ok = false;
        $errClass = null;
        try {
            $manager->decode($tok);
            $ok = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['force_forever'] = $case['force_forever'];
        $entry['grace_period'] = $case['grace_period'];
        $entry['decoded_after_invalidate'] = $ok;
        $entry['exception_class'] = $errClass;
        $entry['stored_value'] = $storage->items['jti-inv-1']['value'] ?? null;
    } elseif ($kind === 'invalidate_disabled') {
        [$manager, , , $factory] = $makeManagerEnv($now, 60, 20160, 0, false);
        $tok = $manager->encode($factory->customClaims(['sub' => '42', 'jti' => 'jti-inv-2'])->make(true));
        $errClass = null;
        try {
            $manager->invalidate($tok);
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'show_blacklist_exception_false') {
        [$manager, , , $factory] = $makeManagerEnv($now, 60, 20160, 0, true, false);
        $tok = $manager->encode($factory->customClaims(['sub' => '42', 'jti' => 'jti-inv-3'])->make(true));
        $manager->invalidate($tok);
        $decoded = $manager->decode($tok);
        $entry['decoded_sub'] = $decoded->get('sub');
    } elseif ($kind === 'grace_period') {
        [$manager, $blacklist, , $factory] = $makeManagerEnv($now, 60, 20160, $case['grace_period']);
        $payload = $factory->customClaims(['sub' => '42', 'jti' => 'jti-grace-1'])->make(true);
        $tok = $manager->encode($payload);
        $manager->invalidate($tok, false);
        Carbon::setTestNow(Carbon::createFromTimestampUTC($now + $case['check_offset_secs']));
        $isBlacklisted = $blacklist->has($payload);
        $decodeOk = false;
        $errClass = null;
        try {
            $manager->decode($tok);
            $decodeOk = true;
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['grace_period'] = $case['grace_period'];
        $entry['check_offset_secs'] = $case['check_offset_secs'];
        $entry['blacklisted'] = $isBlacklisted;
        $entry['decode_ok'] = $decodeOk;
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'grace_idempotent') {
        [$manager, $blacklist, $storage, $factory] = $makeManagerEnv($now, 60, 20160, $case['grace_period']);
        $payload = $factory->customClaims(['sub' => '42', 'jti' => 'jti-grace-2'])->make(true);
        $blacklist->add($payload);
        $firstValidUntil = $storage->items['jti-grace-2']['value']['valid_until'];
        Carbon::setTestNow(Carbon::createFromTimestampUTC($now + $case['second_add_offset_secs']));
        $blacklist->add($payload);
        $secondValidUntil = $storage->items['jti-grace-2']['value']['valid_until'];
        Carbon::setTestNow(Carbon::createFromTimestampUTC($now + $case['check_offset_secs']));
        $entry['first_valid_until'] = $firstValidUntil;
        $entry['second_valid_until'] = $secondValidUntil;
        $entry['extended'] = ($secondValidUntil !== $firstValidUntil);
        $entry['blacklisted_at_original_deadline'] = $blacklist->has($payload);
    } elseif ($kind === 'no_exp_forever') {
        [$manager, $blacklist, $storage] = $makeManagerEnv($now, 60, 20160, 30, true, true, false, [], ['iss', 'iat', 'nbf', 'sub', 'jti']);
        $req = Request::create('https://api.example.test', 'GET');
        $cf = (new ClaimFactory($req))->setTTL(null);
        $pv = (new PayloadValidator())->setRequiredClaims(['iss', 'iat', 'nbf', 'sub', 'jti']);
        $f = new PayloadFactory($cf, $pv);
        $payload = $f->customClaims(['sub' => '42', 'jti' => 'jti-noexp-1'])->make(true);
        $blacklist->add($payload);
        $entry['stored_value'] = $storage->items['jti-noexp-1']['value'];
        $entry['stored_minutes'] = $storage->items['jti-noexp-1']['minutes'];
        $entry['blacklisted_immediately'] = $blacklist->has($payload);
    } elseif ($kind === 'ttl_calculation') {
        [$manager, $blacklist, $storage, $factory] = $makeManagerEnv($now, $case['ttl_minutes'], $case['refresh_ttl_minutes']);
        $payload = $factory->customClaims(['sub' => '42', 'jti' => 'jti-ttl-1'])->make(true);
        $blacklist->add($payload);
        $entry['ttl_minutes'] = $case['ttl_minutes'];
        $entry['refresh_ttl_minutes'] = $case['refresh_ttl_minutes'];
        $entry['stored_minutes'] = $storage->items['jti-ttl-1']['minutes'];
    } elseif ($kind === 'remove_and_clear') {
        [$manager, $blacklist, , $factory] = $makeManagerEnv($now);
        $p1 = $factory->customClaims(['sub' => '42', 'jti' => 'jti-rc-1'])->make(true);
        $p2 = $factory->customClaims(['sub' => '42', 'jti' => 'jti-rc-2'])->make(true);
        $blacklist->add($p1);
        $blacklist->add($p2);
        $hasBefore = [$blacklist->has($p1), $blacklist->has($p2)];
        $removedP1 = $blacklist->remove($p1);
        $hasAfterRemove = [$blacklist->has($p1), $blacklist->has($p2)];
        $blacklist->clear();
        $hasAfterClear = [$blacklist->has($p1), $blacklist->has($p2)];
        $entry['has_before'] = $hasBefore;
        $entry['removed_p1'] = $removedP1;
        $entry['has_after_remove'] = $hasAfterRemove;
        $entry['has_after_clear'] = $hasAfterClear;
    } elseif ($kind === 'refresh') {
        [$manager, $blacklist, , $factory] = $makeManagerEnv(
            $now,
            60,
            20160,
            0,
            true,
            true,
            $case['refresh_iat'],
            $case['persistent_claims'],
        );
        $origPayload = $factory->customClaims([
            'sub' => '42',
            'jti' => 'jti-ref-orig',
            'tenant' => 'acme',
            'ephemeral' => 'drop-me',
        ])->make(true);
        $origToken = $manager->encode($origPayload);

        Carbon::setTestNow(Carbon::createFromTimestampUTC($now + $case['refresh_offset_secs']));
        $resetClaims = (bool) ($case['reset_claims'] ?? false);
        $newToken = $manager->customClaims($case['extra_claims'])->refresh($origToken, false, $resetClaims);
        $newPayload = $manager->decode($newToken)->toArray();

        $oldBlacklisted = $blacklist->has($origPayload);
        $oldDecodeErr = null;
        try {
            $manager->decode($origToken);
        } catch (Throwable $e) {
            $oldDecodeErr = $exceptionShortName($e);
        }

        $entry['refresh_iat'] = $case['refresh_iat'];
        $entry['reset_claims'] = $resetClaims;
        $entry['orig_iat'] = $now;
        $entry['refresh_time'] = $now + $case['refresh_offset_secs'];
        $entry['new_sub'] = $newPayload['sub'];
        $entry['new_iat'] = $newPayload['iat'];
        $entry['new_nbf'] = $newPayload['nbf'];
        $entry['new_exp'] = $newPayload['exp'];
        $entry['new_jti_differs'] = ($newPayload['jti'] !== 'jti-ref-orig');
        $entry['persisted_tenant'] = $newPayload['tenant'] ?? null;
        $entry['dropped_ephemeral'] = !array_key_exists('ephemeral', $newPayload);
        $entry['extra_role'] = $newPayload['role'] ?? null;
        $entry['old_token_blacklisted'] = $oldBlacklisted;
        $entry['old_token_decode_exception'] = $oldDecodeErr;
    } elseif ($kind === 'refresh_blacklisted') {
        [$manager, , , $factory] = $makeManagerEnv($now);
        $tok = $manager->encode($factory->customClaims(['sub' => '42', 'jti' => 'jti-ref-bl'])->make(true));
        $manager->invalidate($tok);
        $errClass = null;
        try {
            $manager->refresh($tok);
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'refresh_expired_window') {
        [$manager, , , $factory] = $makeManagerEnv($now, 60, 120);
        $tok = $manager->encode($factory->customClaims(['sub' => '42', 'jti' => 'jti-ref-exp'])->make(true));
        Carbon::setTestNow(Carbon::createFromTimestampUTC($now + 120 * 60 + 1));
        $errClass = null;
        try {
            $manager->refresh($tok);
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['exception_class'] = $errClass;
    }

    $mbFixtures[] = $entry;
}
$writeJson($fixturesDir . '/manager-and-blacklist.json', [
    'schema' => 1,
    'cases' => $mbFixtures,
]);

// ---------------------------------------------------------------------------
// 5. http-parsers.json
// ---------------------------------------------------------------------------
$parsersInput = $readJson($casesDir . '/http-parsers.json');
$parsersFixtures = [];

foreach ($parsersInput['cases'] as $case) {
    $id = $case['id'];
    $kind = $case['kind'];
    $entry = ['id' => $id, 'kind' => $kind];

    $method = $case['method'] ?? 'GET';
    $query = $case['query'] ?? [];
    $body = $case['body'] ?? [];
    $cookies = $case['cookies'] ?? [];
    $server = $case['server'] ?? [];
    $req = Request::create(
        'https://api.example.test/resource',
        $method,
        $method === 'GET' ? $query : array_merge($query, $body),
        $cookies,
        [],
        $server
    );
    foreach (($case['headers'] ?? []) as $hName => $hVal) {
        $req->headers->set($hName, $hVal);
    }
    if (isset($case['route_params'])) {
        $route = new Route('GET', '/resource/{token}', fn () => 'ok');
        $route->bind($req);
        foreach ($case['route_params'] as $rk => $rv) {
            $route->setParameter($rk, $rv);
        }
        $req->setRouteResolver(fn () => $route);
    }

    if ($kind === 'auth_headers') {
        $p = new AuthHeaders();
        if (isset($case['header_name'])) {
            $p->setHeaderName($case['header_name']);
        }
        if (isset($case['prefix'])) {
            $p->setHeaderPrefix($case['prefix']);
        }
        $entry['parsed'] = $p->parse($req);
    } elseif ($kind === 'query_string') {
        $p = new QueryString();
        if (isset($case['key'])) {
            $p->setKey($case['key']);
        }
        $entry['parsed'] = $p->parse($req);
    } elseif ($kind === 'input_source') {
        $p = new InputSource();
        if (isset($case['key'])) {
            $p->setKey($case['key']);
        }
        $entry['parsed'] = $p->parse($req);
    } elseif ($kind === 'route_params') {
        $p = new RouteParams();
        if (isset($case['key'])) {
            $p->setKey($case['key']);
        }
        $entry['parsed'] = $p->parse($req);
    } elseif ($kind === 'cookies') {
        $p = new Cookies((bool) ($case['decrypt'] ?? false));
        if (isset($case['key'])) {
            $p->setKey($case['key']);
        }
        $entry['parsed'] = $p->parse($req);
    } elseif ($kind === 'chain') {
        $chain = new Parser($req, [
            new AuthHeaders(),
            new QueryString(),
            new InputSource(),
            new RouteParams(),
            new Cookies(false),
        ]);
        $entry['has_token'] = $chain->hasToken();
        $entry['parsed'] = $chain->parseToken();
    }

    $parsersFixtures[] = $entry;
}
$writeJson($fixturesDir . '/http-parsers.json', [
    'schema' => 1,
    'cases' => $parsersFixtures,
]);

// ---------------------------------------------------------------------------
// 6. guard-and-middleware.json
// ---------------------------------------------------------------------------
$gmInput = $readJson($casesDir . '/guard-and-middleware.json');
$gmFixtures = [];

$makeGuardEnv = static function (int $now, ?string $providerModelName = null) use ($makeManagerEnv): array {
    [$manager, $blacklist, $storage, $factory] = $makeManagerEnv($now);
    $user = new TestUser('42', 'jane@example.test', 'synthetic-secret-pw', ['role' => 'member']);
    $userProvider = new TestUserProvider(['42' => $user], $providerModelName ?? TestUser::class);
    $req = Request::create('https://api.example.test/auth/login', 'POST');
    $parser = new Parser($req, [
        new AuthHeaders(),
        new QueryString(),
        new InputSource(),
        new RouteParams(),
        new Cookies(false),
    ]);
    $jwt = new JWT($manager, $parser);
    $jwtAuth = new JWTAuth($manager, new TestAuthAdapter($userProvider), $parser);
    $events = new Dispatcher();
    $guard = new JWTGuard($jwt, $userProvider, $req, $events);
    return [$guard, $jwt, $jwtAuth, $user, $userProvider, $manager, $blacklist];
};

foreach ($gmInput['cases'] as $case) {
    $id = $case['id'];
    $kind = $case['kind'];
    $now = $gmInput['now'];
    $entry = ['id' => $id, 'kind' => $kind];

    if ($kind === 'guard_attempt_and_user') {
        [$guard] = $makeGuardEnv($now);
        $token = $guard->attempt(['email' => 'jane@example.test', 'password' => 'synthetic-secret-pw']);
        $entry['attempt_returned_token'] = is_string($token) && strlen($token) > 20;
        $entry['logged_in_user_id'] = $guard->id();
        // New guard authenticating via Bearer header
        [$guard2] = $makeGuardEnv($now);
        $req2 = Request::create('https://api.example.test/me', 'GET');
        $req2->headers->set('Authorization', 'Bearer ' . $token);
        $guard2->setRequest($req2);
        $entry['bearer_user_id'] = $guard2->user()?->getAuthIdentifier();
        $entry['bearer_claim_role'] = $guard2->payload()->get('role');
    } elseif ($kind === 'guard_attempt_wrong_credentials') {
        [$guard] = $makeGuardEnv($now);
        $result = $guard->attempt(['email' => 'jane@example.test', 'password' => 'wrong-pw']);
        $entry['attempt_result'] = $result;
        $entry['user_is_null'] = ($guard->user() === null);
    } elseif ($kind === 'guard_validate_and_once') {
        [$guard] = $makeGuardEnv($now);
        $entry['validate_valid'] = $guard->validate(['email' => 'jane@example.test', 'password' => 'synthetic-secret-pw']);
        $entry['validate_invalid'] = $guard->validate(['email' => 'jane@example.test', 'password' => 'bad']);
        $entry['user_after_validate_is_null'] = ($guard->user() === null);
        $entry['once_valid'] = $guard->once(['email' => 'jane@example.test', 'password' => 'synthetic-secret-pw']);
        $entry['user_after_once'] = $guard->user()?->getAuthIdentifier();
    } elseif ($kind === 'guard_login_logout_invalidate') {
        [$guard, , , $user] = $makeGuardEnv($now);
        $token = $guard->login($user);
        $guard->logout();
        $entry['user_after_logout_is_null'] = ($guard->user() === null);
        // Re-present token on same blacklist
        $req2 = Request::create('https://api.example.test/me', 'GET');
        $req2->headers->set('Authorization', 'Bearer ' . $token);
        $guard->setRequest($req2);
        $entry['user_with_logged_out_token_is_null'] = ($guard->user() === null);
    } elseif ($kind === 'guard_token_by_id_and_by_id') {
        [$guard] = $makeGuardEnv($now);
        $tok = $guard->tokenById('42');
        $missing = $guard->tokenById('999');
        $entry['token_by_id_found'] = is_string($tok) && strlen($tok) > 20;
        $entry['token_by_id_missing_is_null'] = ($missing === null);
        $entry['by_id_found'] = $guard->byId('42');
        $entry['by_id_user'] = $guard->user()?->getAuthIdentifier();
    } elseif ($kind === 'guard_subject_lock_mismatch') {
        [$guardIssuer, , , $user] = $makeGuardEnv($now, TestUser::class);
        $token = $guardIssuer->login($user);
        [$guardOtherModel] = $makeGuardEnv($now, 'App\\Models\\Admin');
        $req = Request::create('https://api.example.test/admin', 'GET');
        $req->headers->set('Authorization', 'Bearer ' . $token);
        $guardOtherModel->setRequest($req);
        $entry['user_is_null_on_prv_mismatch'] = ($guardOtherModel->user() === null);
    } elseif ($kind === 'guard_user_or_fail_guest') {
        [$guard] = $makeGuardEnv($now);
        $errClass = null;
        try {
            $guard->userOrFail();
        } catch (Throwable $e) {
            $errClass = $exceptionShortName($e);
        }
        $entry['exception_class'] = $errClass;
    } elseif ($kind === 'middleware_authenticate') {
        [$guard, , $jwtAuth, $user] = $makeGuardEnv($now);
        $token = $guard->login($user);
        $mw = new AuthenticateMiddleware($jwtAuth);

        $reqOk = Request::create('https://api.example.test/protected', 'GET');
        $reqOk->headers->set('Authorization', 'Bearer ' . $token);
        $respOk = $mw->handle($reqOk, fn () => new Response('ok', 200));

        $reqMissing = Request::create('https://api.example.test/protected', 'GET');
        $missingStatus = null;
        $missingChallenge = null;
        try {
            $mw->handle($reqMissing, fn () => new Response('ok', 200));
        } catch (UnauthorizedHttpException $e) {
            $missingStatus = $e->getStatusCode();
            $missingChallenge = $e->getHeaders()['WWW-Authenticate'] ?? null;
        }
        $entry['valid_status'] = $respOk->getStatusCode();
        $entry['missing_status'] = $missingStatus;
        $entry['missing_www_authenticate'] = $missingChallenge;
    } elseif ($kind === 'middleware_check') {
        [$guard, , $jwtAuth, $user] = $makeGuardEnv($now);
        $token = $guard->login($user);
        $mw = new CheckMiddleware($jwtAuth);

        $reqGuest = Request::create('https://api.example.test/public', 'GET');
        $respGuest = $mw->handle($reqGuest, fn () => new Response('guest', 200));

        $reqAuth = Request::create('https://api.example.test/public', 'GET');
        $reqAuth->headers->set('Authorization', 'Bearer ' . $token);
        $respAuth = $mw->handle($reqAuth, fn () => new Response('authed', 200));

        $entry['guest_status'] = $respGuest->getStatusCode();
        $entry['auth_status'] = $respAuth->getStatusCode();
        $entry['authenticated_user_id'] = $jwtAuth->user()?->getJWTIdentifier();
    } elseif ($kind === 'middleware_refresh') {
        [$guard, , $jwtAuth, $user] = $makeGuardEnv($now);
        $token = $guard->login($user);
        Carbon::setTestNow(Carbon::createFromTimestampUTC($now + 10));
        $mw = new RefreshMiddleware($jwtAuth);
        $req = Request::create('https://api.example.test/refresh', 'POST');
        $req->headers->set('Authorization', 'Bearer ' . $token);
        $resp = $mw->handle($req, fn () => new Response('refreshed', 200));
        $authHeader = $resp->headers->get('Authorization');
        $entry['status'] = $resp->getStatusCode();
        $entry['has_bearer_header'] = is_string($authHeader) && str_starts_with($authHeader, 'Bearer ');
        $entry['token_rotated'] = is_string($authHeader) && ($authHeader !== 'Bearer ' . $token);
    } elseif ($kind === 'middleware_renew') {
        [$guard, , $jwtAuth, $user] = $makeGuardEnv($now);
        $token = $guard->login($user);
        Carbon::setTestNow(Carbon::createFromTimestampUTC($now + 10));
        $mw = new RenewMiddleware($jwtAuth);
        $req = Request::create('https://api.example.test/renew', 'GET');
        $req->headers->set('Authorization', 'Bearer ' . $token);
        $resp = $mw->handle($req, fn () => new Response('renewed', 200));
        $authHeader = $resp->headers->get('Authorization');
        $entry['status'] = $resp->getStatusCode();
        $entry['authenticated_user_id'] = $jwtAuth->user()?->getJWTIdentifier();
        $entry['has_bearer_header'] = is_string($authHeader) && str_starts_with($authHeader, 'Bearer ');
        $entry['token_rotated'] = is_string($authHeader) && ($authHeader !== 'Bearer ' . $token);
    }

    $gmFixtures[] = $entry;
}
$writeJson($fixturesDir . '/guard-and-middleware.json', [
    'schema' => 1,
    'cases' => $gmFixtures,
]);

// ---------------------------------------------------------------------------
// Manifest (deterministic across PHP 8.5 patch releases)
// ---------------------------------------------------------------------------
$packages = [];
foreach ([
    'php-open-source-saver/jwt-auth',
    'lcobucci/jwt',
    'illuminate/auth',
    'illuminate/cache',
    'illuminate/config',
    'illuminate/container',
    'illuminate/events',
    'illuminate/http',
    'illuminate/routing',
    'illuminate/support',
    'nesbot/carbon',
    'symfony/http-foundation',
] as $pkg) {
    if (InstalledVersions::isInstalled($pkg)) {
        $packages[$pkg] = InstalledVersions::getPrettyVersion($pkg);
    }
}
ksort($packages);

$files = [
    'config-defaults.json' => count($configFixtures),
    'signing.json' => count($signingFixtures),
    'claims-and-validation.json' => count($claimsFixtures),
    'manager-and-blacklist.json' => count($mbFixtures),
    'http-parsers.json' => count($parsersFixtures),
    'guard-and-middleware.json' => count($gmFixtures),
];

$manifest = [
    'format_version' => 1,
    'generator' => 'conformance/php/generate.php',
    'php_minor' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
    'packages' => $packages,
    'files' => $files,
    'total_cases' => array_sum($files),
];
$writeJson($fixturesDir . '/manifest.json', $manifest);
