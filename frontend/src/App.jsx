import React, { useState, useEffect } from 'react';
import {
  BrowserRouter as Router,
  Routes,
  Route,
  Link,
  useNavigate
} from 'react-router-dom';
import axios from 'axios';
import {
  AppBar, Toolbar, Typography, Container, Grid, Card, Button, Box,
  Drawer, List, ListItem, ListItemIcon, ListItemText, IconButton, TextField,
  Alert, CircularProgress, Chip, Table, TableBody, TableCell, TableContainer,
  TableHead, TableRow, Paper
} from '@mui/material';
import {
  Menu as MenuIcon,
  Home as HomeIcon,
  Info as InfoIcon,
  Security as SecurityIcon,
  CheckCircle as CheckCircleIcon,
  Warning as WarningIcon,
  Search as SearchIcon
} from '@mui/icons-material';
import { PieChart, Pie, Cell, ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Legend } from 'recharts';

const API_BASE_URL = 'http://127.0.0.1:8000';

//About Page
// About Page
function AboutPage() {
  return (
    <Container maxWidth="md" sx={{ mt: 6, mb: 6 }}>
      <Card sx={{ p: 4, boxShadow: 3, borderRadius: 2 }}>
        <Typography
          variant="h4"
          component="h1"
          gutterBottom
          fontWeight="bold"
          color="primary"
        >
          About Phishing URL Detection System
        </Typography>

        <Typography variant="body1" paragraph color="text.secondary">
          This system uses machine learning to analyse URL features and
          predict whether a submitted URL is legitimate or phishing.
          The application uses a React frontend, FastAPI backend and
          a trained Random Forest model.
        </Typography>

        <Typography
          variant="h6"
          gutterBottom
          sx={{ mt: 3, fontWeight: 'bold' }}
        >
          Machine Learning Models Evaluated:
        </Typography>

        <Box component="ul" sx={{ pl: 2 }}>
          <li>
            <Typography variant="body1">
              <strong>Logistic Regression:</strong> Used as a baseline
              classification model.
            </Typography>
          </li>

          <li>
            <Typography variant="body1">
              <strong>Random Forest:</strong> Selected model used by the
              application to classify URLs.
            </Typography>
          </li>
        </Box>

        <Typography
          variant="h6"
          gutterBottom
          sx={{ mt: 3, fontWeight: 'bold' }}
        >
          URL Features:
        </Typography>

        <Box component="ul" sx={{ pl: 2 }}>
          <li><Typography>URL and hostname length</Typography></li>
          <li><Typography>Path length</Typography></li>
          <li><Typography>Digit, dot and hyphen counts</Typography></li>
          <li><Typography>Special character count</Typography></li>
          <li><Typography>HTTPS usage</Typography></li>
          <li><Typography>IP address usage</Typography></li>
          <li><Typography>Subdomain count</Typography></li>
        </Box>

        <Typography
          variant="h6"
          gutterBottom
          sx={{ mt: 3, fontWeight: 'bold' }}
        >
          Security:
        </Typography>

        <Box component="ul" sx={{ pl: 2 }}>
          <li>
            <Typography>
              Parameterised SQL queries help protect inspection history
              from SQL injection.
            </Typography>
          </li>

          <li>
            <Typography>
              Concurrent model requests are limited to help protect the
              service from denial-of-service attacks.
            </Typography>
          </li>

          <li>
            <Typography>
              Input validation and defensive error handling prevent
              malformed requests from exposing internal server details.
            </Typography>
          </li>

          <li>
            <Typography>
              CORS restricts browser access to the approved frontend.
            </Typography>
          </li>
        </Box>
      </Card>
    </Container>
  );
}
function NotFoundPage() {
  const navigate = useNavigate();

  return (
    <Container maxWidth="md" sx={{ mt: 10, textAlign: 'center' }}>
      <Typography variant="h1" fontWeight="bold">
        404
      </Typography>

      <Typography variant="h4" sx={{ mt: 2 }}>
        Page Not Found
      </Typography>

      <Typography color="text.secondary" sx={{ mt: 2, mb: 4 }}>
        The page you are looking for does not exist.
      </Typography>

      <Button
        variant="contained"
        onClick={() => navigate('/')}
      >
        Return Home
      </Button>
    </Container>
  );
}
// Home Page
function HomePage({
  urlInput, setUrlInput, handleAnalyze, loading, errorMsg, result,
  sessionHistory, searchQuery, setSearchQuery
}) {
  const isPhishing =
  result?.prediction?.toLowerCase() === 'phishing';

  const confidenceValue = result
  ? Math.round(result.confidence * 100)
  : 0;
  
  const pieData = result ? [
    { name: 'Confidence', value: confidenceValue },
    { name: 'Margin', value: 100 - confidenceValue }
  ] : [];

  const sessionStats = [
    {
      name: 'Legitimate',
      count: sessionHistory.filter(h => !h.label?.toLowerCase().includes('phish') && h.binary_label !== 1).length
    },
    {
      name: 'Phishing',
      count: sessionHistory.filter(h => h.label?.toLowerCase().includes('phish') || h.binary_label === 1).length
    }
  ];

  return (
    <Container maxWidth="lg" sx={{ mt: 5, mb: 6 }}>
      {/* Header Banner */}
      <Box sx={{ textAlign: 'center', mb: 4 }}>
        <Typography
          variant="h3"
          sx={{
          fontSize: { xs: '2rem', sm: '3rem' }
        }} 
        component="h1" fontWeight="bold" color="primary" gutterBottom>
          Phishing URL Threat Detector
        </Typography>
        <Typography variant="h6" color="text.secondary">
          Real-Time Lexical & Machine Learning Security Inspection
        </Typography>
      </Box>

      {/* URL Input Form Card */}
      <Card sx={{ p: 4, mb: 4, boxShadow: 3, borderRadius: 2 }}>
        <form onSubmit={handleAnalyze}>
          <Typography variant="h6" gutterBottom fontWeight="bold" fontSize={{ xs: '1.25rem', sm: '2rem' }}>
            Inspect Website URL:
          </Typography>
            <Box
              sx={{
                display: 'flex',
                flexDirection: { xs: 'column', sm: 'row' },
                flexDirection: { xs: 'column', sm: 'row' },
                gap: 2,
                mt: 1
              }}
            >
            <TextField
              label="Website URL"
              fullWidth
              variant="outlined"
              placeholder="e.g., http://paypal-security-update.com/login"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              disabled={loading}
              required
            />
            <Button
              type="submit"
              variant="contained"
              size="large"
              disabled={loading}
              sx={{
                px: 4,
                minWidth: { xs: '100%', sm: '150px' },
                fontWeight: 'bold'
              }}
            >
              {loading ? <CircularProgress size={24} color="inherit" /> : 'Analyse URL'}
            </Button>
          </Box>
        </form>

        {errorMsg && (
          <Alert severity="error" sx={{ mt: 3 }}>
            {errorMsg}
          </Alert>
        )}

        {/* Verdict Output Banner */}
        {result && (
          <Box
            sx={{
              mt: 4,
              p: 3,
              borderRadius: 2,
              textAlign: 'center',
              bgcolor: isPhishing ? '#fef2f2' : '#f0fdf4',
              border: '2px solid',
              borderColor: isPhishing ? '#ef4444' : '#22c55e',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: 2
            }}
          >
            {isPhishing ? (
              <WarningIcon sx={{ color: '#ef4444', fontSize: 44 }} />
            ) : (
              <CheckCircleIcon sx={{ color: '#22c55e', fontSize: 44 }} />
            )}
            <Box>
              <Typography variant="h4" fontWeight="bold" sx={{ color: isPhishing ? '#b91c1c' : '#15803d' }}>
                VERDICT: {isPhishing ? 'PHISHING DETECTED' : 'LEGITIMATE URL'}
              </Typography>
              <Typography variant="subtitle1" color="text.primary">
                Model Confidence: {confidenceValue}% | Model: {result.model_used || 'Random Forest'}
              </Typography>
            </Box>
          </Box>
        )}
      </Card>

      {/* Visualizations Section */}
      <Grid container spacing={4} sx={{ mb: 4 }}>
        {/* Viz 1: Confidence Gauge */}
        <Grid item xs={12} md={6}>
          <Card sx={{ p: 3, height: '100%', boxShadow: 2, borderRadius: 2 }}>
            <Typography variant="h6" fontWeight="bold" gutterBottom>
              Visualisation 1: Prediction Confidence Score
            </Typography>
            {result ? (
              <Box sx={{ height: 250, mt: 2 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={pieData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={60}
                      outerRadius={85}
                    >
                      <Cell fill={isPhishing ? '#ef4444' : '#22c55e'} />
                      <Cell fill="#e2e8f0" />
                    </Pie>
                    <Tooltip />
                    <Legend />
                  </PieChart>
                </ResponsiveContainer>
              </Box>
            ) : (
              <Box sx={{ height: 250, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <Typography color="text.secondary">Enter a URL to display model confidence visualization</Typography>
              </Box>
            )}
          </Card>
        </Grid>

        {/* Viz 2: Session Verdict Distribution */}
        <Grid item xs={12} md={6}>
          <Card sx={{ p: 3, height: '100%', boxShadow: 2, borderRadius: 2 }}>
            <Typography variant="h6" fontWeight="bold" gutterBottom>
              Visualisation 2: Session Verdict Distribution
            </Typography>
            <Box sx={{ height: 250, mt: 2 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sessionStats}>
                  <XAxis dataKey="name" />
                  <YAxis allowDecimals={false} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#2563eb" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </Box>
          </Card>
        </Grid>
      </Grid>

      {/* Session History & Search Filter */}
      <Card sx={{ p: 4, boxShadow: 2, borderRadius: 2 }}>
        <Typography variant="h6" fontWeight="bold" gutterBottom>
          Inspection History & Logged Queries
        </Typography>
        <Box sx={{ display: 'flex', alignItems: 'center', mb: 3, gap: 1 }}>
          <SearchIcon color="action" />
          <TextField
            label="Search inspection history"
            fullWidth
            size="small"
            variant="outlined"
            placeholder="Search through past inspected URLs..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </Box>

        <TableContainer component={Paper} variant="outlined">
          <Table>
            <TableHead sx={{ bgcolor: '#f1f5f9' }}>
              <TableRow>
                <TableCell><strong>URL</strong></TableCell>
                <TableCell><strong>Verdict</strong></TableCell>
                <TableCell align="right"><strong>Confidence</strong></TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {sessionHistory.length > 0 ? (
                sessionHistory.map((row, idx) => {
                  const rowPhish = row.label?.toLowerCase().includes('phish') || row.binary_label === 1;
                  return (
                    <TableRow key={idx}>
                      <TableCell sx={{ wordBreak: 'break-all' }}>{row.url}</TableCell>
                      <TableCell>
                        <Chip
                          label={rowPhish ? 'Phishing' : 'Legitimate'}
                          color={rowPhish ? 'error' : 'success'}
                          size="small"
                          sx={{ fontWeight: 'bold' }}
                        />
                      </TableCell>
                      <TableCell align="right">
                        {Math.round((row.confidence || row.probability || 0.95) * 100)}%
                      </TableCell>
                    </TableRow>
                  );
                })
              ) : (
                <TableRow>
                  <TableCell colSpan={3} align="center">
                    <Typography color="text.secondary">No inspections recorded in current session.</Typography>
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Container>
  );
}

// ---------------- MAIN APP ROOT COMPONENT ----------------
function App() {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [urlInput, setUrlInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [errorMsg, setErrorMsg] = useState(null);
  const [sessionHistory, setSessionHistory] = useState([]);

  // Session ID persistence
  const [sessionId] = useState(() => {
    let saved = localStorage.getItem('phish_session_id');
    if (!saved) {
      saved = crypto.randomUUID();
      localStorage.setItem('phish_session_id', saved);
    }
    return saved;
  });

  const toggleDrawer = (open) => () => {
    setDrawerOpen(open);
  };

  const handleAnalyze = async (e) => {
  e.preventDefault();

  if (!urlInput.trim()) return;

  setLoading(true);
  setErrorMsg(null);
  setResult(null);

  try {
    const response = await axios.post(`${API_BASE_URL}/predict`, {
      url: urlInput,
      session_id: sessionId
    });

    setResult(response.data);
    fetchHistory();

  } catch (err) {

    if (!err.response) {
      setErrorMsg('Cannot connect to the server. Please try again.');

    } else if (err.response.status === 400) {
      setErrorMsg(
        err.response.data?.message ||
        'Please enter a valid website URL.'
      );

    } else if (err.response.status === 422) {
      setErrorMsg(
        'Invalid input. Please check the URL and try again.'
      );

    } else if (err.response.status === 503) {
      setErrorMsg(
        'System busy. Please wait a moment and try again.'
      );

    } else {
      setErrorMsg(
        err.response.data?.message ||
        'Something went wrong while analysing the URL.'
      );
    }

  } finally {
    setLoading(false);
  }
};

  const fetchHistory = async () => {
    try {
      const res = await axios.get(`${API_BASE_URL}/history`, {
        params: { session_id: sessionId, q: searchQuery }
      });
      setSessionHistory(res.data);
    } catch (err) {
      console.error('Failed to fetch history:', err);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, [searchQuery]);

  return (
    <Router>
      <Box sx={{ display: 'flex', flexDirection: 'column', minHeight: '100vh', bgcolor: 'background.default' }}>
        {/* Navigation Bar */}
        <AppBar position="static">
          <Toolbar>
            <IconButton edge="start" color="inherit" onClick={toggleDrawer(true)} sx={{ mr: 2 }}>
              <MenuIcon />
            </IconButton>
            <SecurityIcon sx={{ mr: 1 }} />
            <Typography variant="h6" sx={{ flexGrow: 1, fontWeight: 'bold' }}>
              Phishing URL Detector
            </Typography>
            <Button color="inherit" component={Link} to="/">Home</Button>
            <Button color="inherit" component={Link} to="/about">About</Button>
          </Toolbar>
        </AppBar>

        {/* Sidebar Drawer */}
        <Drawer anchor="left" open={drawerOpen} onClose={toggleDrawer(false)}>
          <Box sx={{ width: 250 }} role="presentation" onClick={toggleDrawer(false)}>
            <List>
              <ListItem button component={Link} to="/">
                <ListItemIcon><HomeIcon /></ListItemIcon>
                <ListItemText primary="Home Dashboard" />
              </ListItem>
              <ListItem button component={Link} to="/about">
                <ListItemIcon><InfoIcon /></ListItemIcon>
                <ListItemText primary="About Project" />
              </ListItem>
            </List>
          </Box>
        </Drawer>

        {/* Page Content */}
        <Routes>
          <Route
            path="/"
            element={
              <HomePage
                urlInput={urlInput}
                setUrlInput={setUrlInput}
                handleAnalyze={handleAnalyze}
                loading={loading}
                errorMsg={errorMsg}
                result={result}
                sessionHistory={sessionHistory}
                searchQuery={searchQuery}
                setSearchQuery={setSearchQuery}
              />
            }
          />
          <Route path="/about" element={<AboutPage />} />
          <Route path="*" element={<NotFoundPage />} />

        </Routes>

        {/* Footer */}
        <Box component="footer" sx={{ py: 3, px: 2, mt: 'auto', bgcolor: '#fff', borderTop: '1px solid #e2e8f0', textAlign: 'center' }}>
          <Typography variant="body2" color="text.secondary">
            COS30049 Computing Technology Innovation Project © 2026
          </Typography>
        </Box>
      </Box>
    </Router>
  );
}

export default App;