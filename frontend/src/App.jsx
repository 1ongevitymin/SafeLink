import { BrowserRouter, Routes, Route, useLocation } from "react-router-dom";
import { AnimatePresence } from "framer-motion";

import Home from "./pages/Home";
import CheckUrl from "./pages/CheckUrl";
import Result from "./pages/Result";
import Report from "./pages/Report";
import Dashboard from "./pages/Dashboard";
import BlockedPage from "./pages/BlockedPage";
import Login from "./pages/Login";
import Register from "./pages/Register";
import Mypage from "./pages/MyPage";
import CommunityDB from "./pages/CommunityDB";
import AdminDashboard from "./pages/AdminDashboard";
import EmailVerified from "./pages/EmailVerified";

import AdminRoute from "./components/AdminRoute";
import PageTransition from "./components/PageTransition";

function AnimatedRoutes() {
  const location = useLocation();

  return (
    <AnimatePresence mode="wait">
      <Routes location={location} key={location.pathname}>
        <Route
          path="/"
          element={
            <PageTransition>
              <Home />
            </PageTransition>
          }
        />

        <Route
          path="/check"
          element={
            <PageTransition>
              <CheckUrl />
            </PageTransition>
          }
        />

        <Route
          path="/result/:id"
          element={
            <PageTransition>
              <Result />
            </PageTransition>
          }
        />

        <Route
          path="/report/:id"
          element={
            <PageTransition>
              <Report />
            </PageTransition>
          }
        />

        <Route
          path="/dashboard"
          element={
            <PageTransition>
              <Dashboard />
            </PageTransition>
          }
        />

        <Route
          path="/blocked"
          element={
            <PageTransition>
              <BlockedPage />
            </PageTransition>
          }
        />

        <Route
          path="/login"
          element={
            <PageTransition>
              <Login />
            </PageTransition>
          }
        />

        <Route
          path="/register"
          element={
            <PageTransition>
              <Register />
            </PageTransition>
          }
        />

        <Route
          path="/mypage"
          element={
            <PageTransition>
              <Mypage />
            </PageTransition>
          }
        />

        <Route
          path="/communitydb"
          element={
            <PageTransition>
              <CommunityDB />
            </PageTransition>
          }
        />

        <Route
          path="/email-verified"
          element={
            <PageTransition>
              <EmailVerified />
            </PageTransition>
          }
        />

        <Route
          path="/admin"
          element={
            <AdminRoute>
              <PageTransition>
                <AdminDashboard />
              </PageTransition>
            </AdminRoute>
          }
        />
      </Routes>
    </AnimatePresence>
  );
}

function App() {
  return (
    <BrowserRouter>
      <AnimatedRoutes />
    </BrowserRouter>
  );
}

export default App;