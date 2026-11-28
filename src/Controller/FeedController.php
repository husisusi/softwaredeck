<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck\Controller;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use GlpiPlugin\Softwaredeck\BackgroundRunner;
use Session;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Background step of the vulnerability download.
 *
 * The page's JavaScript calls this URL one request after the other. Each call
 * does AT MOST ONE request to the NVD (or one EPSS download) and returns a
 * short status, so no page view and no PHP request ever waits for a long
 * download. Without an open page nothing is downloaded - and nothing is
 * needed, because nobody looks at the data.
 *
 * Protection: GLPI session with the right to read software; the custom
 * header X-Softwaredeck-Step cannot be sent by another web site without a
 * CORS pre-flight (which this server never allows), so a foreign page cannot
 * trigger downloads (CSRF). Pace and locking are enforced in NvdFeed.
 */
final class FeedController extends AbstractPageController
{
    #[Route('/Feed/Step', name: 'softwaredeck_feed_step', methods: ['GET'])]
    public function step(Request $request): Response
    {
        $this->checkReadRight();
        if ($request->headers->get('X-Softwaredeck-Step') !== '1') {
            throw new AccessDeniedHttpException();
        }
        $site = $request->headers->get('Sec-Fetch-Site');
        if ($site !== null && !in_array($site, ['same-origin', 'none'], true)) {
            throw new AccessDeniedHttpException();
        }
        // The session lock is not needed here and would block other page loads.
        if (function_exists('session_write_close') && session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        $body = BackgroundRunner::step();
        if (!Session::haveRight('config', UPDATE)) {
            unset($body['error']);
        }

        $response = new JsonResponse($body);
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        return $response;
    }
}
