import React from 'react';
import { Box, Container, Typography, Button } from '@mui/material';

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, errorInfo) {
    console.error("ErrorBoundary caught an error:", error, errorInfo);
  }

  handleReload = () => {
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <Container maxWidth="sm" sx={{ mt: 8, textAlign: 'center' }}>
          <Box sx={{ p: 4, border: '1px solid #ef4444', borderRadius: 2, bgcolor: '#fef2f2' }}>
            <Typography variant="h5" color="error" gutterBottom fontWeight="bold">
              Something went wrong.
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 3 }}>
              An unexpected UI error occurred. Please reload the application.
            </Typography>
            <Button variant="contained" color="error" onClick={this.handleReload}>
              Reload Page
            </Button>
          </Box>
        </Container>
      );
    }
    return this.props.children;
  }
}

export default ErrorBoundary;