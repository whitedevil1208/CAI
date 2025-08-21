import requests
import json
import asyncio
import aiohttp
import streamlit as st
import os
from typing import Optional, Dict, Any
from dotenv import load_dotenv

load_dotenv()

class OllamaGemmaModel:
    """Local Gemma3 model interface using Ollama - FIXED VERSION"""
    
    def __init__(self, model_name: str = "gemma3:latest"):
        self.model_name = model_name
        self.base_url = os.getenv("OLLAMA_HOST", "http://localhost:11434")
        self.timeout = int(os.getenv("OLLAMA_TIMEOUT", "120"))
        
        # Check if Ollama is running
        if not self._check_ollama_status():
            st.error("❌ Ollama is not running. Please start Ollama first!")
            st.info("💡 Run: `ollama serve` in terminal")
            st.stop()
        
        # Check if model exists (FIXED LOGIC)
        if not self._check_model_exists():
            st.error(f"❌ Model {self.model_name} not found!")
            st.info(f"📋 Available models:")
            self._show_available_models()
            st.info(f"💡 To use your gemma3 model, make sure .env contains: OLLAMA_MODEL=gemma3:latest")
            st.stop()
        else:
            st.success(f"✅ Using model: {self.model_name}")
    
    def _check_ollama_status(self) -> bool:
        """Check if Ollama server is running"""
        try:
            response = requests.get(f"{self.base_url}/api/tags", timeout=5)
            return response.status_code == 200
        except:
            return False
    
    def _check_model_exists(self) -> bool:
        """Check if the specified model exists - FIXED"""
        try:
            response = requests.get(f"{self.base_url}/api/tags", timeout=5)
            if response.status_code == 200:
                models = response.json().get("models", [])
                # Check exact model name match
                for model in models:
                    if model["name"] == self.model_name:
                        return True
                return False
            return False
        except Exception as e:
            st.error(f"Error checking models: {str(e)}")
            return False
    
    def _show_available_models(self):
        """Show available models to help user"""
        try:
            response = requests.get(f"{self.base_url}/api/tags", timeout=5)
            if response.status_code == 200:
                models = response.json().get("models", [])
                if models:
                    for model in models:
                        st.write(f"• {model['name']} ({model.get('size', 'Unknown size')})")
                else:
                    st.write("No models found")
        except:
            st.write("Could not retrieve model list")
    
    async def call(self, prompt: str, system_prompt: Optional[str] = None) -> str:
        """Make async call to local Ollama model - FIXED"""
        try:
            # Prepare the request payload
            payload = {
                "model": self.model_name,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": 0.1,
                    "num_ctx": 4096,
                    "top_p": 0.9,
                    "repeat_penalty": 1.1
                }
            }
            
            if system_prompt:
                payload["system"] = system_prompt
            
            # Make async request
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self.base_url}/api/generate",
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=self.timeout)
                ) as response:
                    
                    if response.status == 200:
                        result = await response.json()
                        return result.get("response", "No response generated")
                    else:
                        error_text = await response.text()
                        return f"Error: {error_text}"
                        
        except asyncio.TimeoutError:
            return "⏰ Request timed out. Model may be processing a complex query."
        except Exception as e:
            return f"❌ Error calling Ollama: {str(e)}"
    
    def get_model_info(self) -> Dict[str, Any]:
        """Get information about the current model"""
        try:
            response = requests.post(
                f"{self.base_url}/api/show",
                json={"name": self.model_name},
                timeout=10
            )
            if response.status_code == 200:
                return response.json()
            return {}
        except:
            return {}
