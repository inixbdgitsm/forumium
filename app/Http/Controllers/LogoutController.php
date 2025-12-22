<?php

namespace App\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Session;

class LogoutController extends Controller
{

    public function __invoke(): RedirectResponse
    {
        
        // 1. Logout lokal Forumium
        Auth::logout();
        Session::invalidate();
        Session::regenerateToken();

        // 2. Generate payload logout SSO
        $payload = base64_encode(json_encode([
            'time' => now()->timestamp,
        ]));

        $signature = hash_hmac(
            'sha256',
            $payload,
            config('services.forumium.secret')
        );

        // 3. Redirect ke Laravel utama (SSO Logout)
        return redirect(
            config('services.forumium.url')
            . '/forum/logout'
            . '?payload=' . urlencode($payload)
            . '&signature=' . $signature
        );
    }

}
