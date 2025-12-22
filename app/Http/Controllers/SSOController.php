<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class SSOController extends Controller
{
    public function login(Request $request)
    {
        $payload   = $request->query('payload');
        $signature = $request->query('signature');

        if (!$payload || !$signature) {
            abort(403, 'Invalid SSO request');
        }

        $expected = hash_hmac(
            'sha256',
            $payload,
            config('services.forumium.secret')
        );

        // dd([
        //     'payload_received' => $payload,
        //     'signature_received' => $signature,
        //     'expected_signature' => $expected,
        //     'secret' => config('services.forumium.secret'),
        // ]);        
        // dd([
        //     'expected' => $expected,
        //     'incoming' => $signature,
        //     'match' => hash_equals($expected, $signature),
        // ]);

        if (!hash_equals($expected, $signature)) {
            abort(403, 'Invalid SSO signature');
        }

        // 2. Decode payload
        $userData = json_decode(base64_decode($payload), true);
        // dd($userData);
        if (!$userData || !isset($userData['email'])) {
            abort(403, 'Invalid payload');
        }

        if (now()->timestamp - $userData['time'] > 60) {
            abort(403, 'SSO token expired');
        }


        // 3. Create / Update user
        $user = User::firstOrCreate(
            ['email' => $userData['email']],
            [
                'name'              => $userData['name'] ?? 'User',
                'password'          => bcrypt(str()->random(32)),
                'email_verified_at' => now(),
            ]
        );

        if (is_null($user->email_verified_at)) {
            $user->update(['email_verified_at' => now()]);
        }


        // dd($user);
        // 4. Login user
        Auth::guard('web')->login($user, true);
        $request->session()->regenerate();
        // dd(
        //     Auth::check(),
        //     request()->cookies->all()
        // );

        // 5. Redirect ke forum
        return redirect('/');
    }

}
