<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Support\Facades\Auth;

class SSOOnly
{
    public function handle($request, Closure $next)
    {
        // Sudah login → lanjut
        if (Auth::check()) {
            return $next($request);
        }

        // Belum login → redirect ke Laravel utama
        return redirect(config('services.forumium.url') . '/login');
    }
}
